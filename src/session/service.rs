//! Stateful session service and lifecycle management.

use chrono::Utc;
use rand_core::{OsRng, RngCore};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    config::Config,
    db::{DatabaseStore, StoreTx, models::Session},
    error::AppError,
};

/// Service managing persistent session lifecycle, dual-timeout expiry, and revocation.
#[derive(Clone)]
pub struct SessionService {
    store: Arc<dyn DatabaseStore>,
    config: Arc<Config>,
}

impl std::fmt::Debug for SessionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionService")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SessionService {
    pub fn new(store: Arc<dyn DatabaseStore>, config: Arc<Config>) -> Self {
        Self { store, config }
    }

    pub(crate) fn store(&self) -> &Arc<dyn DatabaseStore> {
        &self.store
    }

    /// Returns a reference to the application configuration.
    pub fn config(&self) -> &Arc<Config> {
        &self.config
    }

    /// Generate the canonical 64-character lowercase hex raw session ID (32 OsRng bytes).
    ///
    /// Delegates to [`crate::session::generate_session_id`]: a single generator guarantees
    /// every session token carries 256-bit entropy. Never logged or persisted directly.
    pub(crate) fn generate_raw_id() -> String {
        super::generate_session_id()
    }

    /// Returns the SHA-256 lowercase hex digest of a raw session ID.
    ///
    /// Delegates to [`crate::session::hash_session_id`]: a single hash function, so
    /// stored `token_hash` values are comparable regardless of call site.
    /// Deterministic 64-character hex output safe to query and store.
    pub fn hash_raw_id(raw_id: &str) -> String {
        super::hash_session_id(raw_id)
    }

    /// Create a new session for `user_id`.
    ///
    /// Generates a 256-bit entropy session token, SHA-256 hashes it for database storage,
    /// enforces per-user concurrent session limits, and generates a CSRF token for cookie sessions.
    ///
    /// Returns `(Session, raw_session_token)`.
    pub async fn create_session(
        &self,
        user_id: Uuid,
        session_type: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(Session, String), AppError> {
        self.create_session_inner(user_id, None, session_type, ip, user_agent)
            .await
    }

    /// Read the user's current Argon2id PHC string for a credential-freshness check.
    ///
    /// A missing row and a failed lookup both surface as `SessionInvalid`, so this path
    /// gains no user-enumerating error variant.
    pub async fn current_credential_hash(&self, user_id: Uuid) -> Result<String, AppError> {
        self.store
            .users()
            .get_user_by_id(user_id)
            .await?
            .map(|user| user.password_hash)
            .ok_or(AppError::SessionInvalid)
    }

    /// Session creation gated on credential freshness (issue #37).
    ///
    /// `expected_credential_hash` is the Argon2id PHC string verified at login.
    /// It is compared against the live row under the existing user `FOR NO KEY UPDATE`
    /// lock — a cheap string compare, never a re-hash — so a password reset
    /// committing between verification and insert rejects with
    /// `InvalidCredentials` instead of minting a stale session.
    pub async fn create_session_checked(
        &self,
        user_id: Uuid,
        expected_credential_hash: &str,
        session_type: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(Session, String), AppError> {
        self.create_session_inner(
            user_id,
            Some(expected_credential_hash),
            session_type,
            ip,
            user_agent,
        )
        .await
    }

    async fn create_session_inner(
        &self,
        user_id: Uuid,
        expected_credential_hash: Option<&str>,
        session_type: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(Session, String), AppError> {
        let store = self.store.clone();
        let expected_credential_hash = expected_credential_hash.map(str::to_owned);
        let session_type_owned = session_type.to_owned();
        let (session, raw_id) = crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let expected_credential_hash = expected_credential_hash.clone();
            let session_type_owned = session_type_owned.clone();
            async move {
                // `self` is only borrowed for `create_session_in`, which
                // regenerates the raw id per attempt, so a conflict retry
                // never reuses an aborted session id.
                let this = self;
                let mut tx = store.begin().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to begin transaction for create_session");
                    e
                })?;

                let result = this
                    .create_session_in(
                        &mut *tx,
                        user_id,
                        expected_credential_hash.as_deref(),
                        &session_type_owned,
                    )
                    .await;
                let (session, raw_id) = match result {
                    Ok(result) => result,
                    Err(error) => {
                        let _ = tx.rollback().await;
                        return Err(error);
                    }
                };

                tx.commit().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to commit session creation transaction");
                    e
                })?;

                Ok((session, raw_id))
            }
        })
        .await?;

        tracing::info!(
            event = "session_created",
            user_id = %user_id,
            session_type = session_type,
            ip = ip.unwrap_or("unknown"),
            user_agent = user_agent.unwrap_or("unknown"),
        );

        Ok((session, raw_id))
    }

    /// Insert the session row on the caller's store transaction.
    ///
    /// Callers that must atomically couple session issuance with another state change
    /// own the transaction; the standalone paths wrap this in
    /// [`Self::create_session_inner`]. Takes the user lock via the locked
    /// credential read, constant-time compares the snapshot when one is
    /// given, enforces the per-user session cap (oldest `last_active_at`
    /// evicted first), then inserts.
    pub(crate) async fn create_session_in(
        &self,
        tx: &mut dyn StoreTx,
        user_id: Uuid,
        expected_credential_hash: Option<&str>,
        session_type: &str,
    ) -> Result<(Session, String), AppError> {
        let raw_id = Self::generate_raw_id();
        let token_hash = Self::hash_raw_id(&raw_id);

        let now = Utc::now();
        let absolute_expires_at = now + self.config.session.absolute_lifetime();

        let csrf_token = if session_type == "cookie" {
            let mut csrf_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut csrf_bytes);
            Some(hex::encode(csrf_bytes))
        } else {
            None
        };

        // Locked read: serializes concurrent creations for this user and
        // yields the live credential for the freshness compare below.
        let current = tx
            .users()
            .get_password_hash_locked(user_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to lock user row for session capacity check");
                e
            })?;

        // Missing user rejects with no user-enumerating variant; a present
        // snapshot must match the live credential constant-time.
        let fresh = match (current.as_deref(), expected_credential_hash) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(stored), Some(expected)) => {
                stored.len() == expected.len()
                    && bool::from(stored.as_bytes().ct_eq(expected.as_bytes()))
            }
        };
        if !fresh {
            return Err(AppError::SessionInvalid);
        }

        // Enforce maximum concurrent active sessions limit per user.
        if self.config.session.max_active_sessions_per_user > 0 {
            let mut active: Vec<Session> = tx
                .sessions()
                .list_user_sessions(user_id)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "Failed to check active sessions for capacity limit");
                    e
                })?
                .into_iter()
                .filter(|s| s.absolute_expires_at > now)
                .collect();
            active.sort_by_key(|s| s.last_active_at);

            let max = self.config.session.max_active_sessions_per_user;
            if active.len() >= max {
                let to_evict = active.len() - max + 1;
                for oldest in &active[..to_evict] {
                    tx.sessions().delete_session(oldest.id).await.map_err(|e| {
                        tracing::error!(error = %e, "Failed to evict oldest active sessions");
                        e
                    })?;
                }
            }
        }

        let csrf_ref = csrf_token.as_deref();
        let session = tx
            .sessions()
            .create_session(
                user_id,
                &token_hash,
                session_type,
                csrf_ref,
                absolute_expires_at,
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to insert session");
                e
            })?;

        Ok((session, raw_id))
    }

    /// Convenience wrapper for session creation without explicit IP or User-Agent metadata.
    pub async fn create_session_simple(
        &self,
        user_id: Uuid,
        session_type: &str,
    ) -> Result<(Session, String), AppError> {
        self.create_session(user_id, session_type, None, None).await
    }

    /// Look up and validate an active session by its raw session token.
    ///
    /// Verifies absolute expiry before idle timeout, eagerly invalidates expired rows,
    /// and updates `last_active_at` on active sessions.
    pub async fn get_session(&self, raw_id: &str) -> Result<Session, AppError> {
        let token_hash = Self::hash_raw_id(raw_id);
        let now = Utc::now();

        let session = self
            .store
            .sessions()
            .get_session_by_token_hash(&token_hash)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Database error fetching session");
                e
            })?
            .ok_or(AppError::SessionNotFound)?;

        // Defence-in-depth: check absolute timeout first.
        if now > session.absolute_expires_at {
            tracing::info!(event = "session_expired", reason = "absolute",);
            if let Err(e) = self.invalidate_by_hash(&token_hash).await {
                tracing::warn!(event = "expired_session_purge_failed", error = %e);
            }
            return Err(AppError::SessionExpired);
        }

        // Check sliding idle timeout second.
        let idle_deadline = session.last_active_at
            + chrono::Duration::from_std(self.config.session.idle_timeout())
                .map_err(|_| AppError::Internal)?;
        if now > idle_deadline {
            tracing::info!(event = "session_expired", reason = "idle",);
            if let Err(e) = self.invalidate_by_hash(&token_hash).await {
                tracing::warn!(event = "expired_session_purge_failed", error = %e);
            }
            return Err(AppError::SessionExpired);
        }

        // Update sliding activity window.
        self.store
            .sessions()
            .touch_session(session.id, now)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to update session last_active_at");
                e
            })?;

        let mut session = session;
        session.last_active_at = now;
        Ok(session)
    }

    /// Alias for [`get_session`](Self::get_session) validating a raw token.
    pub async fn validate_session(&self, raw_token: &str) -> Result<Session, AppError> {
        self.get_session(raw_token).await
    }

    /// Touch session activity timestamp by token hash after verifying timeouts.
    pub async fn touch_session(&self, token_hash: &str) -> Result<(), AppError> {
        let now = Utc::now();
        let session = self
            .store
            .sessions()
            .get_session_by_token_hash(token_hash)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Database error fetching session to touch");
                e
            })?
            .ok_or(AppError::SessionNotFound)?;

        // Defence-in-depth: check absolute timeout first.
        if now > session.absolute_expires_at {
            tracing::info!(event = "session_expired", reason = "absolute",);
            if let Err(e) = self.invalidate_by_hash(token_hash).await {
                tracing::warn!(event = "expired_session_purge_failed", error = %e);
            }
            return Err(AppError::SessionExpired);
        }

        // Check sliding idle timeout second.
        let idle_deadline = session.last_active_at
            + chrono::Duration::from_std(self.config.session.idle_timeout())
                .map_err(|_| AppError::Internal)?;
        if now > idle_deadline {
            tracing::info!(event = "session_expired", reason = "idle",);
            if let Err(e) = self.invalidate_by_hash(token_hash).await {
                tracing::warn!(event = "expired_session_purge_failed", error = %e);
            }
            return Err(AppError::SessionExpired);
        }

        self.store
            .sessions()
            .touch_session(session.id, now)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to touch session");
                e
            })?;
        Ok(())
    }

    /// Invalidate a session by raw session token. Idempotent.
    pub async fn invalidate_session(&self, raw_id: &str) -> Result<(), AppError> {
        let token_hash = Self::hash_raw_id(raw_id);
        self.invalidate_by_hash(&token_hash).await
    }

    /// Alias for [`invalidate_session`](Self::invalidate_session).
    pub async fn revoke_session(&self, raw_id: &str) -> Result<(), AppError> {
        self.invalidate_session(raw_id).await
    }

    /// Invalidate a session by its stored SHA-256 hash. Idempotent.
    pub async fn invalidate_by_hash(&self, token_hash: &str) -> Result<(), AppError> {
        Self::revoke_by_hash(&self.store, token_hash).await
    }

    /// Store-only session revocation by stored SHA-256 hash. Idempotent.
    ///
    /// Transactional (begin + user fence + delete + commit) so the
    /// revocation serializes with a concurrent OAuth link: link fences
    /// the same user doc before its session check, so whichever
    /// transaction fences second conflicts and retries whole-body
    /// (link re-checks the session; revoke re-fences and deletes).
    /// A session delete alone does not conflict with a link's session
    /// fence on Mongo (proven on replica set); the shared user fence
    /// is the mechanism. Residuals: `delete_user` cascade does not
    /// fence the user, and standalone/pseudo-transaction topologies
    /// have inert fences.
    pub(crate) async fn revoke_by_hash(
        store: &Arc<dyn DatabaseStore>,
        token_hash: &str,
    ) -> Result<(), AppError> {
        // Resolve outside the transaction: an already-gone session is
        // the idempotent Ok, with no transaction opened.
        let resolved = match store
            .sessions()
            .get_session_by_token_hash(token_hash)
            .await
        {
            Ok(session) => session,
            Err(e) => {
                tracing::error!(error = %e, "Failed to resolve session by hash");
                return Err(e);
            }
        };
        let Some(session) = resolved else {
            return Ok(());
        };
        let user_id = session.user_id;

        let store = Arc::clone(store);
        let token_hash_owned = token_hash.to_string();
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let token_hash = token_hash_owned.clone();
            async move {
                let mut tx = match store.begin().await {
                    Ok(tx) => tx,
                    Err(AppError::TransactionNotSupported) => {
                        // Standalone Mongo without opt-in: a single-doc
                        // delete needs no transaction. Restore the
                        // pre-transactional logout path on this topology.
                        store
                            .sessions()
                            .delete_by_token_hash(&token_hash)
                            .await
                            .map(|_| ())
                            .map_err(|e| {
                                tracing::error!(error = %e, "Failed to delete session by hash");
                                e
                            })?;
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to begin transaction for session invalidation");
                        return Err(e);
                    }
                };

                // Fence the user before the delete (user -> session lock
                // order, as in link). Tolerate a missing user: deleted
                // after resolution, its sessions are already gone.
                let _ = tx
                    .users()
                    .get_password_hash_locked(user_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, user_id = %user_id, "Failed to lock user row for session invalidation");
                        e
                    })?;

                tx.sessions()
                    .delete_by_token_hash(&token_hash)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "Failed to delete session by hash");
                        e
                    })?;
                tx.commit().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to commit session invalidation");
                    e
                })?;
                Ok(())
            }
        })
        .await?;
        Ok(())
    }

    /// Invalidate all active and inactive sessions belonging to `user_id`.
    pub async fn invalidate_all_user_sessions(&self, user_id: Uuid) -> Result<(), AppError> {
        let store = self.store.clone();
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            async move {
                let mut tx = store.begin().await.map_err(|e| {
                    tracing::error!(error = %e, user_id = %user_id, "Failed to begin transaction for revoke-all");
                    e
                })?;

                // Serialize with rotate_session, which locks this row before
                // deleting/inserting sessions: whichever tx locks first wins, so no
                // rotate can mint a session this DELETE never sees. The locked read
                // is the lock; a missing user still revokes (zero rows) as before.
                let _ = tx
                    .users()
                    .get_password_hash_locked(user_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, user_id = %user_id, "Failed to lock user row for revoke-all");
                        e
                    })?;

                tx.sessions()
                    .delete_user_sessions(user_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, user_id = %user_id, "Failed to delete all user sessions");
                        e
                    })?;

                tx.commit().await.map_err(|e| {
                    tracing::error!(error = %e, user_id = %user_id, "Failed to commit revoke-all sessions transaction");
                    e
                })?;

                Ok(())
            }
        })
        .await?;

        tracing::info!(
            event = "all_sessions_invalidated",
            user_id = %user_id,
        );

        Ok(())
    }

    /// Alias for [`invalidate_all_user_sessions`](Self::invalidate_all_user_sessions).
    pub async fn revoke_all_user_sessions(&self, user_id: Uuid) -> Result<(), AppError> {
        self.invalidate_all_user_sessions(user_id).await
    }

    /// Atomically rotate a session: validates old session, revokes it within a transaction,
    /// and issues a fresh session preserving the original absolute expiry deadline.
    pub async fn rotate_session(
        &self,
        old_raw_id: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(Session, String), AppError> {
        // get_session validates existence, enforces absolute expiry first, enforces idle timeout second,
        // and eagerly purges expired sessions returning AppError::SessionExpired.
        let old_session = self.get_session(old_raw_id).await?;
        let old_hash = Self::hash_raw_id(old_raw_id);

        let store = self.store.clone();
        let old_hash_owned = old_hash.clone();
        let session_type_owned = old_session.session_type.clone();
        let old_session_user_id = old_session.user_id;
        let old_absolute_expires_at = old_session.absolute_expires_at;
        let (session, raw_id) = crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let old_hash = old_hash_owned.clone();
            let session_type_owned = session_type_owned.clone();
            async move {
                let mut tx = store.begin().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to begin transaction for rotate_session");
                    e
                })?;

                // Serialize with reset_password's purge: the reset tx locks the user
                // row before deleting sessions, so whichever tx locks first wins.
                // Reset-first leaves no locked session row below.
                if tx
                    .users()
                    .get_password_hash_locked(old_session_user_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "Failed to lock user row for session rotation");
                        e
                    })?
                    .is_none()
                {
                    let _ = tx.rollback().await;
                    return Err(AppError::SessionInvalid);
                }

                // Locked re-read: exactly one concurrent rotation sees the row and
                // deletes it; the loser blocks, then finds it gone — no replay.
                let locked = tx
                    .sessions()
                    .get_session_locked(&old_hash, old_session_user_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "Failed to lock old session during rotation");
                        e
                    })?;
                let Some(locked) = locked else {
                    let _ = tx.rollback().await;
                    return Err(AppError::SessionNotFound);
                };

                // Re-check the absolute deadline inside the transaction: the
                // pre-tx `get_session` validation can go stale while this task
                // waits for the row locks, and rotation must not mint from a
                // deadline that has already passed.
                let now = tx.now().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to read clock for session rotation");
                    e
                })?;
                if now > locked.absolute_expires_at {
                    let _ = tx.rollback().await;
                    return Err(AppError::SessionExpired);
                }

                if let Err(e) = tx.sessions().delete_session(locked.id).await {
                    tracing::error!(error = %e, "Failed to delete old session during rotation");
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                let raw_id = Self::generate_raw_id();
                let token_hash = Self::hash_raw_id(&raw_id);
                // Preserve old absolute deadline to prevent infinite session extension (ASVS L1)
                let absolute_expires_at = old_absolute_expires_at;

                let csrf_token = if session_type_owned == "cookie" {
                    let mut csrf_bytes = [0u8; 32];
                    OsRng.fill_bytes(&mut csrf_bytes);
                    Some(hex::encode(csrf_bytes))
                } else {
                    None
                };

                let session = match tx
                    .sessions()
                    .create_session(
                        old_session_user_id,
                        &token_hash,
                        &session_type_owned,
                        csrf_token.as_deref(),
                        absolute_expires_at,
                    )
                    .await
                {
                    Ok(session) => session,
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to insert rotated session");
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                };

                tx.commit().await.map_err(|e| {
                    tracing::error!(error = %e, "Failed to commit session rotation transaction");
                    e
                })?;

                Ok((session, raw_id))
            }
        })
        .await?;

        // Token hashes are stable session correlators — never log them.
        tracing::info!(
            event = "session_rotated",
            user_id = %old_session.user_id,
            ip = ip.unwrap_or("unknown"),
            user_agent = user_agent.unwrap_or("unknown"),
        );

        Ok((session, raw_id))
    }

    /// List active, non-expired sessions for a user ordered by most recently active.
    ///
    /// Excludes both absolute-expired and idle-expired rows, mirroring the
    /// `get_session`/`touch_session` validation so listings never advertise a
    /// session those paths would reject.
    pub async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError> {
        let now = Utc::now();
        let idle = chrono::Duration::from_std(self.config.session.idle_timeout())
            .map_err(|_| AppError::Internal)?;
        let mut sessions: Vec<Session> = self
            .store
            .sessions()
            .list_user_sessions(user_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to list sessions for user");
                e
            })?
            .into_iter()
            .filter(|s| s.absolute_expires_at > now && s.last_active_at + idle > now)
            .collect();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.last_active_at));

        Ok(sessions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    #[cfg(feature = "postgres")]
    use sqlx::PgPool;
    use std::collections::HashSet;

    #[test]
    fn test_session_id_entropy() {
        let mut ids = HashSet::with_capacity(1000);
        for _ in 0..1000 {
            let id = SessionService::generate_raw_id();
            assert_eq!(
                id.len(),
                64,
                "raw session ID must be 64 hex chars (32 bytes)"
            );
            assert!(
                id.chars().all(|c| c.is_ascii_hexdigit()),
                "raw session ID must be hex"
            );
            ids.insert(id);
        }
        assert_eq!(
            ids.len(),
            1000,
            "all 1000 generated session IDs must be unique"
        );
    }

    #[test]
    fn service_delegates_to_canonical_generator_and_hash() {
        // Single generator/hash: service and crate-root outputs share shape.
        let id = SessionService::generate_raw_id();
        assert_eq!(id.len(), crate::session::generate_session_id().len());
        assert_eq!(
            SessionService::hash_raw_id(&id),
            crate::session::hash_session_id(&id)
        );
    }

    #[test]
    fn test_hash_determinism() {
        let raw = "abcdef0123456789abcdef0123456789";
        let hash1 = SessionService::hash_raw_id(raw);
        let hash2 = SessionService::hash_raw_id(raw);
        assert_eq!(hash1, hash2, "hashing must be deterministic");
        assert_eq!(hash1.len(), 64, "SHA-256 hash must be 64 hex characters");
        assert!(
            hash1.chars().all(|c| c.is_ascii_hexdigit()),
            "hash must be lowercase hex"
        );

        let hash_other = SessionService::hash_raw_id("fedcba9876543210fedcba9876543210");
        assert_ne!(
            hash1, hash_other,
            "distinct raw tokens must yield distinct hashes"
        );
    }

    #[test]
    fn test_idle_timeout_logic() {
        let now = Utc::now();
        let idle_timeout = Duration::minutes(30);

        // Case 1: Active 31 minutes ago -> expired
        let last_active_expired = now - Duration::minutes(31);
        let expired_deadline = last_active_expired + idle_timeout;
        assert!(
            now > expired_deadline,
            "session inactive for 31m must exceed 30m idle deadline"
        );

        // Case 2: Active 10 minutes ago -> active
        let last_active_valid = now - Duration::minutes(10);
        let valid_deadline = last_active_valid + idle_timeout;
        assert!(
            now <= valid_deadline,
            "session active 10m ago must be within 30m idle deadline"
        );
    }

    #[test]
    fn test_absolute_timeout_logic() {
        let now = Utc::now();

        // Case 1: Expiry in the past -> expired
        let expired_at = now - Duration::seconds(1);
        assert!(now > expired_at, "past absolute expiry must be expired");

        // Case 2: Expiry in future -> active
        let valid_at = now + Duration::hours(12);
        assert!(now <= valid_at, "future absolute expiry must be active");
    }

    #[cfg(feature = "postgres")]
    async fn live_pool() -> Option<PgPool> {
        dotenvy::dotenv().ok();
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = crate::db::init_pool_with_options(
            &url,
            crate::db::DbPoolOptions {
                max_connections: 2,
                min_connections: 1,
                ..Default::default()
            },
        )
        .await
        .expect("DATABASE_URL is set, so the expiry test pool must connect");
        Some(pool)
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn list_user_sessions_excludes_idle_and_absolute_expired() {
        let Some(pool) = live_pool().await else {
            eprintln!("SKIP: list_user_sessions expiry test needs DATABASE_URL");
            return;
        };
        let config = Arc::new(crate::config::Config {
            database_url: String::new(),
            ..Default::default()
        });
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let service = SessionService::new(store, config.clone());
        let idle_margin = i64::try_from(config.session.idle_timeout_secs).unwrap_or(1800) + 120;

        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'test-hash')")
            .bind(user_id)
            .bind(format!("list_expiry_{user_id}@example.com"))
            .execute(&pool)
            .await
            .expect("seed expiry-test user");

        let (active, _) = service
            .create_session_simple(user_id, "cookie")
            .await
            .expect("active session");
        let (idle, _) = service
            .create_session_simple(user_id, "cookie")
            .await
            .expect("idle-expired session");
        let (absolute, _) = service
            .create_session_simple(user_id, "cookie")
            .await
            .expect("absolute-expired session");

        let now = Utc::now();
        sqlx::query("UPDATE sessions SET last_active_at = $1 WHERE token_hash = $2")
            .bind(now - Duration::seconds(idle_margin))
            .bind(&idle.token_hash)
            .execute(&pool)
            .await
            .expect("backdate idle-expired row");
        sqlx::query(
            "UPDATE sessions SET last_active_at = $1, absolute_expires_at = $2 WHERE token_hash = $3",
        )
        .bind(now)
        .bind(now - Duration::seconds(60))
        .bind(&absolute.token_hash)
        .execute(&pool)
        .await
        .expect("backdate absolute-expired row");

        let listed = service
            .list_user_sessions(user_id)
            .await
            .expect("list sessions");
        let hashes: Vec<&str> = listed.iter().map(|s| s.token_hash.as_str()).collect();
        assert!(
            hashes.contains(&active.token_hash.as_str()),
            "active session must be listed"
        );
        assert!(
            !hashes.contains(&idle.token_hash.as_str()),
            "idle-expired row must be excluded"
        );
        assert!(
            !hashes.contains(&absolute.token_hash.as_str()),
            "absolute-expired row must be excluded"
        );
        assert_eq!(listed.len(), 1, "only the active session is listed");

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("remove expiry-test user");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn create_session_stamps_after_transaction_start() {
        let Some(pool) = live_pool().await else {
            eprintln!("SKIP: session stamp test needs DATABASE_URL");
            return;
        };
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));

        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'test-hash')")
            .bind(user_id)
            .bind(format!("stamp_{user_id}@example.com"))
            .execute(&pool)
            .await
            .expect("seed stamp-test user");

        let mut tx = store.begin().await.expect("begin");
        let begin = Utc::now();
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let absolute_expires_at = Utc::now() + Duration::hours(1);
        let session = tx
            .sessions()
            .create_session(
                user_id,
                "stamp-token-hash",
                "cookie",
                None,
                absolute_expires_at,
            )
            .await
            .expect("create session");
        tx.commit().await.expect("commit");

        assert!(
            session.created_at - begin >= Duration::seconds(1),
            "created_at must be stamped at insert, not transaction start: {} vs {begin}",
            session.created_at
        );
        assert!(
            session.last_active_at - begin >= Duration::seconds(1),
            "last_active_at must be stamped at insert, not transaction start"
        );
        assert!(
            Duration::seconds(0) <= absolute_expires_at - session.absolute_expires_at
                && absolute_expires_at - session.absolute_expires_at < Duration::seconds(1),
            "absolute expiry must be preserved: {} vs {absolute_expires_at}",
            session.absolute_expires_at
        );

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("remove stamp-test user");
    }
}
