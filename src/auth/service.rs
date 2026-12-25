//! Core auth service business logic.
//!
//! All seven operations: signup, login, logout, verify_email, resend_verification,
//! request_password_reset, reset_password.
//!
//! Security invariants enforced here (non-exhaustive):
//! - `password.chars().count()` for all length checks (not `.len()`)
//! - Argon2 dummy verify on login miss (anti-enumeration timing)
//! - signup returns Ok(()) on duplicate email (anti-enumeration)
//! - request_password_reset and resend_verification always query the DB and always
//!   return Ok(()) (anti-enumeration)
//! - token tables are DELETE-on-consume within a transaction (no TOCTOU)
//! - reset_password deletes ALL reset tokens and pending 2FA challenges for the user
//! - reset_password marks the email verified: the reset link proves mailbox possession
//! - email dispatch is detached from the response path (mailer latency is never observable)

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use chrono::Utc;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

/// Canonical email form: trim, NFC, lowercase, NFC again — lowercasing can
/// emit decomposed sequences, so NFC must be last for stored bytes to match.
pub(crate) fn normalize_email(email: &str) -> String {
    email
        .trim()
        .nfc()
        .collect::<String>()
        .to_lowercase()
        .nfc()
        .collect()
}

/// Unlinks OAuth identities for providers that never assert `email_verified`.
///
/// Called only while proving mailbox ownership on a previously unverified
/// account: any such identity was provisioned from an unverified email claim.
async fn unlink_untrusted_oauth_accounts(
    tx: &mut dyn crate::db::StoreTx,
    user_id: Uuid,
) -> AppResult<()> {
    let accounts = tx.oauth().list_accounts_for_user(user_id).await?;
    for account in accounts {
        if crate::oauth::service::is_untrusted_email_provider(&account.provider_id) {
            tx.oauth()
                .unlink_account(user_id, &account.provider_id)
                .await?;
        }
    }
    Ok(())
}

use crate::{
    auth::models::{validate_email, validate_password},
    config::AppConfig,
    crypto::{
        argon2::{generate_dummy_hash, hash_password, needs_rehash, verify_password},
        token::{generate_token, hash_token},
    },
    db::{DatabaseStore, models::is_unusable_password_hash},
    email::{EmailDispatcher, PasswordResetEmailPayload, VerificationEmailPayload},
    error::{AppError, AppResult, ConfigError},
};

#[allow(async_fn_in_trait)]
pub trait AuthService: Send + Sync {
    async fn signup(&self, email: &str, password: &str) -> AppResult<()>;
    async fn login(&self, email: &str, password: &str) -> AppResult<Uuid>;
    async fn logout(&self, session_id: &str) -> AppResult<()>;
    async fn verify_email(&self, token: &str) -> AppResult<()>;
    async fn resend_verification(&self, email: &str) -> AppResult<()>;
    async fn request_password_reset(&self, email: &str) -> AppResult<()>;
    async fn reset_password(&self, token: &str, new_password: &str) -> AppResult<()>;
}

/// Proof of a successful credential check: the user id plus the exact Argon2id
/// PHC string that was verified. Session creation compares this snapshot
/// against the live row under `FOR NO KEY UPDATE`; a mismatch means a concurrent
/// password change superseded the check and the session must not be minted.
#[derive(Clone)]
pub struct AuthenticatedLogin {
    pub user_id: Uuid,
    pub credential_hash: String,
}

// Manual `Debug`: the snapshot is a live credential authenticator.
impl std::fmt::Debug for AuthenticatedLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedLogin")
            .field("user_id", &self.user_id)
            .field("credential_hash", &"[redacted]")
            .finish()
    }
}

pub struct AuthServiceImpl {
    store: Arc<dyn DatabaseStore>,
    pub config: Arc<AppConfig>,
    /// Pre-computed dummy PHC string used on login when no user row is found.
    /// Hashed at construction with the SAME Argon2 params as `config`, which is
    /// exact parity for stored hashes at the current parameters. A stored hash
    /// from an older generation verifies at its own cost until it is rehashed
    /// on its next successful login; that migration window is a documented
    /// residual, not closed by this field.
    dummy_hash: String,
    dispatcher: Arc<EmailDispatcher>,
    // Test-only proof of dummy reset-work invocation; never in Debug/logs/responses.
    dummy_reset_count: AtomicUsize,
    // Test-only proof of dummy reset-work rollback completion; never in Debug/logs/responses.
    dummy_reset_completed_count: AtomicUsize,
    // Test-only proof of dummy resend-work invocation; never in Debug/logs/responses.
    dummy_resend_count: AtomicUsize,
    // Test-only proof of dummy resend-work rollback completion; never in Debug/logs/responses.
    dummy_resend_completed_count: AtomicUsize,
}

impl std::fmt::Debug for AuthServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthServiceImpl")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuthServiceImpl {
    /// Constructs the service and pre-computes the dummy Argon2id PHC string.
    ///
    /// Fails fast if config params are invalid or Argon2 construction fails.
    pub(crate) fn new(
        store: Arc<dyn DatabaseStore>,
        config: Arc<AppConfig>,
        dispatcher: Arc<EmailDispatcher>,
    ) -> Result<Self, AppError> {
        config.validate().map_err(AppError::Config)?;
        // Fail closed: verification required without a mailer strands every
        // account at signup (the outbox never claims without a sender).
        // Auto-disabling verification here would silently weaken the default.
        if config.require_email_verification && dispatcher.sender().is_none() {
            return Err(AppError::Config(ConfigError::InvalidValue {
                field: "require_email_verification",
                reason: "email verification is required but no email sender is configured; provide an EmailSender or explicitly disable require_email_verification",
            }));
        }
        // After the guard so a doomed boot pays no Argon2 cost.
        let dummy_hash = generate_dummy_hash(&config)?;
        dispatcher.ensure_worker_started();
        Ok(Self {
            store,
            config,
            dummy_hash,
            dispatcher,
            dummy_reset_count: AtomicUsize::new(0),
            dummy_reset_completed_count: AtomicUsize::new(0),
            dummy_resend_count: AtomicUsize::new(0),
            dummy_resend_completed_count: AtomicUsize::new(0),
        })
    }

    pub(crate) fn store(&self) -> &Arc<dyn DatabaseStore> {
        &self.store
    }

    // ─── Signup ──────────────────────────────────────────────────────────────

    /// Register a new account.
    ///
    /// Anti-enumeration: always returns `Ok(())` even on duplicate email. Duplicate
    /// emails roll back the transaction cleanly without leaking account existence.
    pub async fn signup(&self, email: &str, password: &str) -> AppResult<()> {
        validate_email(email)?;
        validate_password(password, &self.config)?;

        let config = Arc::clone(&self.config);
        let pw = password.to_string();
        let password_hash = tokio::task::spawn_blocking(move || hash_password(&pw, &config))
            .await
            .map_err(|_| AppError::Internal)??;

        let normalized_email = normalize_email(email);
        validate_email(&normalized_email)?;

        let mut tx = self.store.begin().await?;

        // Attempt insert; detect duplicate via the store's typed error.
        let user = match tx
            .users()
            .create_user(&normalized_email, &password_hash)
            .await
        {
            Ok(user) => user,
            Err(AppError::EmailAlreadyExists) => {
                let _ = tx.rollback().await;
                tracing::info!(email = %normalized_email, "signup attempt on existing account");
                return Ok(());
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };
        let user_id = user.id;

        // Generate and store verification token inside same transaction
        let (raw_token, token_hash) = generate_token();
        let ttl = self.config.verification_token_ttl_secs as i64;
        let expires_at = Utc::now() + chrono::Duration::seconds(ttl);

        let insert_res = tx
            .tokens()
            .create_verification_token(user_id, &token_hash, expires_at)
            .await;

        if let Err(e) = insert_res {
            let _ = tx.rollback().await;
            return Err(e);
        }

        let url = EmailDispatcher::build_verification_url(
            self.dispatcher.base_url().unwrap_or(""),
            &raw_token,
        );
        let payload = VerificationEmailPayload {
            user_id,
            to: normalized_email.clone(),
            token: raw_token,
            url,
            expires_at,
        };
        let payload_json = serde_json::to_value(&payload).map_err(|e| {
            tracing::error!(err = %e, "failed to serialize verification payload");
            AppError::Internal
        })?;

        let outbox_res = tx
            .outbox()
            .insert_outbox(
                &normalized_email,
                crate::db::models::EMAIL_TYPE_VERIFICATION,
                payload_json,
            )
            .await;

        if let Err(e) = outbox_res {
            let _ = tx.rollback().await;
            return Err(e);
        }

        tx.commit().await?;

        self.dispatcher.on_outbox_committed().await;

        Ok(())
    }

    // ─── Login ───────────────────────────────────────────────────────────────

    /// Consumes Argon2-equivalent CPU time so a missing or unusable credential
    /// is indistinguishable from a wrong password.
    async fn verify_dummy_password(&self, password: &str) {
        let dummy_hash = self.dummy_hash.clone();
        let pw = password.to_string();
        if let Err(join_err) = tokio::task::spawn_blocking(move || {
            let _ = verify_password(&pw, &dummy_hash);
        })
        .await
        {
            tracing::debug!(err = %join_err, "dummy password verify task failed");
        }
    }

    /// Rehash a verified credential whose PHC parameters predate the configured
    /// Argon2 parameters; returns the live hash to use as the credential proof.
    ///
    /// Argon2 runs off-lock. The write is a compare-and-swap in a short
    /// transaction that locks the user row and updates only when the stored hash
    /// still equals the one that was verified: a concurrent password change or
    /// rehash loses the swap, and the login fails closed with
    /// `InvalidCredentials` rather than minting a session for a superseded
    /// password; the client may retry the login.
    async fn rehash_if_stale(
        &self,
        user_id: Uuid,
        verified_hash: &str,
        password: &str,
    ) -> AppResult<String> {
        if !needs_rehash(verified_hash, &self.config)? {
            return Ok(verified_hash.to_string());
        }

        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                event = "argon2_parameters_stale",
                "a stored password hash uses non-current Argon2 parameters; rehashing on \
                 successful login. Until every account has logged in, login timing can \
                 differ between unknown accounts and not-yet-rehashed ones."
            );
        });

        let config = Arc::clone(&self.config);
        let pw = password.to_string();
        let new_hash = tokio::task::spawn_blocking(move || hash_password(&pw, &config))
            .await
            .map_err(|_| AppError::Internal)??;

        let store = self.store.clone();
        let verified_hash = verified_hash.to_string();
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let new_hash = new_hash.clone();
            let verified_hash = verified_hash.clone();
            async move {
                let mut tx = store.begin().await?;
                if !tx.is_transactional() {
                    let _ = tx.rollback().await;
                    return Err(AppError::TransactionNotSupported);
                }

                let current = tx.users().get_password_hash_locked(user_id).await?;
                if current.as_deref() != Some(verified_hash.as_str()) {
                    let _ = tx.rollback().await;
                    // Same shape as a wrong password: no oracle for "existed, then changed".
                    return Err(AppError::InvalidCredentials);
                }

                if let Err(e) = tx.users().update_password_hash(user_id, &new_hash).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                tx.commit().await?;
                Ok(new_hash)
            }
        })
        .await
    }

    /// Best-effort dummy reset work for an unregistered email: mirrors the
    /// registered transaction's lock-select, prior-token delete, and outbox
    /// insert against a fresh random user id, then rolls back. The token
    /// INSERT cannot mirror (FK to a nonexistent user) — the one accepted
    /// residual delta. Failures are logged at debug and never change `Ok(())`.
    async fn run_dummy_reset_work(
        &self,
        normalized_email: &str,
        dummy_user_id: Uuid,
        payload_json: serde_json::Value,
    ) {
        self.dummy_reset_count.fetch_add(1, Ordering::SeqCst);

        let work = async {
            let mut tx = self.store.begin().await?;

            tx.users().get_password_hash_locked(dummy_user_id).await?;

            tx.tokens()
                .delete_user_password_reset_tokens(dummy_user_id)
                .await?;

            // Without rollback support the outbox row would persist and could
            // send unsolicited reset mail to an unregistered address.
            if tx.is_transactional() {
                tx.outbox()
                    .insert_outbox(
                        normalized_email,
                        crate::db::models::EMAIL_TYPE_PASSWORD_RESET,
                        payload_json,
                    )
                    .await?;
            }

            tx.rollback().await?;
            self.dummy_reset_completed_count
                .fetch_add(1, Ordering::SeqCst);
            Ok::<(), AppError>(())
        }
        .await;

        if let Err(err) = work {
            tracing::debug!(err = %err, "dummy reset work failed");
        }
    }

    /// Best-effort dummy work for an unregistered resend request: mirrors the
    /// registered transaction's lock-select, prior-token delete and outbox
    /// insert against a fresh random user id, then rolls back. The token
    /// INSERT cannot mirror (FK to a nonexistent user) — the one accepted
    /// residual delta, same as [`Self::run_dummy_reset_work`]. Failures are
    /// logged at debug and never change `Ok(())`.
    async fn run_dummy_verification_resend_work(
        &self,
        normalized_email: &str,
        dummy_user_id: Uuid,
        payload_json: serde_json::Value,
    ) {
        self.dummy_resend_count.fetch_add(1, Ordering::SeqCst);

        let work = async {
            let mut tx = self.store.begin().await?;

            tx.users().get_password_hash_locked(dummy_user_id).await?;

            tx.tokens()
                .delete_verification_tokens_for_user(dummy_user_id)
                .await?;

            // Without rollback support the outbox row would persist and could be
            // delivered as a real verification mail for a nonexistent account.
            if tx.is_transactional() {
                tx.outbox()
                    .insert_outbox(
                        normalized_email,
                        crate::db::models::EMAIL_TYPE_VERIFICATION,
                        payload_json,
                    )
                    .await?;
            }

            tx.rollback().await?;
            self.dummy_resend_completed_count
                .fetch_add(1, Ordering::SeqCst);
            Ok::<(), AppError>(())
        }
        .await;

        if let Err(err) = work {
            tracing::debug!(err = %err, "dummy verification resend work failed");
        }
    }

    /// Authenticate and return the user's `Uuid` on success.
    ///
    /// Anti-enumeration: always runs Argon2 verify even when email not found.
    /// Timing delta between "wrong password" and "unknown email" must be negligible.
    pub async fn login(&self, email: &str, password: &str) -> AppResult<Uuid> {
        Ok(self.login_with_proof(email, password).await?.user_id)
    }

    /// Authenticate and return the user id plus the verified credential snapshot.
    ///
    /// The snapshot lets session creation re-check credential freshness inside
    /// the user-row lock (cheap string compare, no Argon2 under the lock), so a
    /// password reset committing between verification and session insert cannot
    /// be bypassed. Argon2 work stays outside any lock, as before. A stored hash
    /// at non-current Argon2 parameters is rehashed after a successful verify,
    /// and the returned snapshot is the live post-update hash.
    pub async fn login_with_proof(
        &self,
        email: &str,
        password: &str,
    ) -> AppResult<AuthenticatedLogin> {
        let normalized_email = normalize_email(email);

        let maybe_user = self
            .store
            .users()
            .get_user_by_email(&normalized_email)
            .await?;

        match maybe_user {
            None => {
                // Anti-enumeration: run dummy verify to consume equivalent CPU time.
                // A JoinError here (panic/cancel) still maps to InvalidCredentials:
                // the timing signal is best-effort, the error signal is exact.
                self.verify_dummy_password(password).await;
                Err(AppError::InvalidCredentials)
            }
            Some(user) => {
                let user_id = user.id;
                let hash = user.password_hash.clone();
                let email_verified = user.email_verified;

                // Accounts created via OAuth have an empty or unusable password sentinel.
                // Execute dummy Argon2id verification to eliminate timing differences.
                if is_unusable_password_hash(&hash) {
                    self.verify_dummy_password(password).await;
                    return Err(AppError::InvalidCredentials);
                }

                // Snapshot reused as the freshness proof after verify; compared as a
                // string inside the session lock, never re-hashed there.
                let credential_hash = hash.clone();
                let pw = password.to_string();
                let valid = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
                    .await
                    .map_err(|_| AppError::Internal)??;

                if !valid {
                    return Err(AppError::InvalidCredentials);
                }

                if self.config.require_email_verification && !email_verified {
                    return Err(AppError::InvalidCredentials);
                }

                // Converge the stored hash to the configured cost: the returned
                // hash is the live post-update credential, never the stale one.
                let credential_hash = self
                    .rehash_if_stale(user_id, &credential_hash, password)
                    .await?;

                Ok(AuthenticatedLogin {
                    user_id,
                    credential_hash,
                })
            }
        }
    }

    // ─── Logout ───────────────────────────────────────────────────────────────

    /// Invalidate the server-side session for `session_id`.
    ///
    /// Reuses the session service's fenced, idempotent revocation primitive so
    /// there is exactly one revocation implementation. An absent or already
    /// revoked token is `Ok`; store failures propagate.
    pub async fn logout(&self, session_id: &str) -> AppResult<()> {
        self.revoke_session(session_id).await
    }

    /// Revocation is store-only: it needs no `Config`, so a non-Postgres build
    /// cannot trip over a default config for a backend it does not have.
    #[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
    async fn revoke_session(&self, session_id: &str) -> AppResult<()> {
        let token_hash = crate::session::SessionService::hash_raw_id(session_id);
        crate::session::SessionService::revoke_by_hash(&self.store, &token_hash).await
    }

    /// No session backend is compiled in, so the shared revocation primitive is
    /// unavailable: fail closed instead of reporting a revocation that did not happen.
    #[cfg(not(any(feature = "postgres", feature = "mysql", feature = "mongodb")))]
    async fn revoke_session(&self, _session_id: &str) -> AppResult<()> {
        Err(AppError::Internal)
    }

    // ─── Verify email ─────────────────────────────────────────────────────────

    /// Consume an email verification token and mark the user's email as verified.
    ///
    /// TOCTOU-free atomic deletion & consumption:
    /// Atomically deletes the token row and retrieves user_id & expires_at.
    /// If missing, returns `InvalidToken`.
    /// If expired, returns `TokenExpired`.
    /// On success, updates user's `email_verified = true` and `updated_at = NOW()`.
    /// Mailbox proof on a previously unverified account also unlinks untrusted
    /// OAuth identities and revokes that user's sessions in the same transaction.
    pub async fn verify_email(&self, token: &str) -> AppResult<()> {
        let token_hash = hash_token(token)?;
        let store = self.store.clone();

        // Whole tx body retries on transient write conflict: the aborted
        // tx rolls back the token consume, so a retry re-consumes it.
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            async move {
                let mut tx = store.begin().await?;
                if !tx.is_transactional() {
                    let _ = tx.rollback().await;
                    return Err(AppError::TransactionNotSupported);
                }

                let consumed = tx.tokens().consume_verification_token(&token_hash).await?;

                let consumed = match consumed {
                    None => {
                        let _ = tx.rollback().await;
                        return Err(AppError::InvalidToken);
                    }
                    Some(token) => token,
                };

                let user_id = consumed.user_id;

                if consumed.expires_at < Utc::now() {
                    tx.commit().await?;
                    return Err(AppError::TokenExpired);
                }

                // Lock the user row and read whether this proof transitions an
                // unverified account to verified. Missing user rolls back,
                // which restores the just-consumed token.
                let was_verified = match tx.users().get_email_verified_locked(user_id).await {
                    Ok(Some(verified)) => verified,
                    Ok(None) => {
                        let _ = tx.rollback().await;
                        return Err(AppError::InvalidToken);
                    }
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                };

                if let Err(e) = tx.users().set_email_verified(user_id, true).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                if !was_verified {
                    // Mailbox proof invalidates trust derived from the unverified
                    // email claim: unlink untrusted OAuth identities and revoke
                    // sessions minted while the account was still unverified.
                    if let Err(e) = unlink_untrusted_oauth_accounts(&mut *tx, user_id).await {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                    if let Err(e) = tx.sessions().delete_user_sessions(user_id).await {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                }

                tx.commit().await?;
                Ok(())
            }
        })
        .await
    }

    // ─── Resend verification ─────────────────────────────────────────────────

    /// Reissue the email verification link.
    ///
    /// Anti-enumeration: always queries the DB, always prepares the same token
    /// and payload, and always returns `Ok(())`. Single-live-token: prior
    /// verification tokens for the user are deleted in the same locked
    /// transaction that inserts the fresh one. Unregistered requests run
    /// rolled-back dummy work instead.
    pub async fn resend_verification(&self, email: &str) -> AppResult<()> {
        validate_email(email)?;
        let normalized_email = normalize_email(email);

        // Always run the same SELECT — round-trip cost is structurally identical.
        let maybe_user = self
            .store
            .users()
            .get_user_by_email(&normalized_email)
            .await?;

        // Shared preparation for both populations; unregistered artefacts discarded.
        let payload_user_id = maybe_user
            .as_ref()
            .map(|user| user.id)
            .unwrap_or_else(Uuid::new_v4);
        let (raw_token, token_hash) = generate_token();
        let ttl = self.config.verification_token_ttl_secs as i64;
        let expires_at = Utc::now() + chrono::Duration::seconds(ttl);

        let url = EmailDispatcher::build_verification_url(
            self.dispatcher.base_url().unwrap_or(""),
            &raw_token,
        );
        let payload = VerificationEmailPayload {
            user_id: payload_user_id,
            to: normalized_email.clone(),
            token: raw_token,
            url,
            expires_at,
        };
        let payload_json = serde_json::to_value(&payload).map_err(|e| {
            tracing::error!(err = %e, "failed to serialize verification payload");
            AppError::Internal
        })?;

        if let Some(user) = maybe_user {
            let user_id = user.id;
            let store = self.store.clone();

            // Tx section only (token/payload precomputed above stay outside):
            // a conflict retry re-runs delete-then-insert, preserving the
            // single-live-token policy.
            let resend_result = crate::db::with_write_conflict_retry(|| {
                let store = store.clone();
                let normalized_email = normalized_email.clone();
                let payload_json = payload_json.clone();
                async move {
                    let mut tx = store.begin().await?;
                    if !tx.is_transactional() {
                        let _ = tx.rollback().await;
                        return Err(AppError::TransactionNotSupported);
                    }

                    // Serialize concurrent issuance for this user: the row lock orders
                    // racing requests so the second DELETE observes the first INSERT.
                    if tx
                        .users()
                        .get_password_hash_locked(user_id)
                        .await?
                        .is_none()
                    {
                        let _ = tx.rollback().await;
                        return Ok(());
                    }

                    if let Err(e) = tx
                        .tokens()
                        .delete_verification_tokens_for_user(user_id)
                        .await
                    {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    let insert_res = tx
                        .tokens()
                        .create_verification_token(user_id, &token_hash, expires_at)
                        .await;

                    if let Err(e) = insert_res {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    let outbox_res = tx
                        .outbox()
                        .insert_outbox(
                            &normalized_email,
                            crate::db::models::EMAIL_TYPE_VERIFICATION,
                            payload_json,
                        )
                        .await;

                    if let Err(e) = outbox_res {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    tx.commit().await?;

                    Ok(())
                }
            })
            .await;

            match resend_result {
                Ok(()) => self.dispatcher.on_outbox_committed().await,
                Err(err) => {
                    tracing::error!(err = %err, "registered resend verification failed");
                }
            }
        } else {
            self.run_dummy_verification_resend_work(
                &normalized_email,
                payload_user_id,
                payload_json,
            )
            .await;
        }

        Ok(())
    }
    // ─── Request password reset ───────────────────────────────────────────────

    /// Initiate a password reset flow.
    ///
    /// Anti-enumeration: always queries DB, always prepares the same token and
    /// payload, and always returns `Ok(())` regardless of whether the email
    /// exists. Unregistered requests run rolled-back dummy work instead.
    pub async fn request_password_reset(&self, email: &str) -> AppResult<()> {
        validate_email(email)?;
        let normalized_email = normalize_email(email);

        // Always run the same SELECT — round-trip cost is structurally identical
        let maybe_user = self
            .store
            .users()
            .get_user_by_email(&normalized_email)
            .await?;

        // Shared preparation for both populations; unregistered artefacts discarded.
        let payload_user_id = maybe_user
            .as_ref()
            .map(|user| user.id)
            .unwrap_or_else(Uuid::new_v4);
        let (raw_token, token_hash) = generate_token();
        let ttl = self.config.reset_token_ttl_secs as i64;
        let expires_at = Utc::now() + chrono::Duration::seconds(ttl);

        let url =
            EmailDispatcher::build_reset_url(self.dispatcher.base_url().unwrap_or(""), &raw_token);
        let payload = PasswordResetEmailPayload {
            user_id: payload_user_id,
            to: normalized_email.clone(),
            token: raw_token,
            url,
            expires_at,
        };
        let payload_json = serde_json::to_value(&payload).map_err(|e| {
            tracing::error!(err = %e, "failed to serialize password reset payload");
            AppError::Internal
        })?;

        if let Some(user) = maybe_user {
            let user_id = user.id;
            let store = self.store.clone();

            // Tx section only (token/payload precomputed above stay outside):
            // a conflict retry re-runs delete-then-insert, preserving the
            // single-live-token policy.
            let reset_result = crate::db::with_write_conflict_retry(|| {
                let store = store.clone();
                let normalized_email = normalized_email.clone();
                let payload_json = payload_json.clone();
                async move {
                    let mut tx = store.begin().await?;
                    if !tx.is_transactional() {
                        let _ = tx.rollback().await;
                        return Err(AppError::TransactionNotSupported);
                    }

                    // Serialize concurrent issuance for this user: the row lock orders
                    // racing requests so the second DELETE observes the first INSERT,
                    // preserving the single-live-token policy. Held through commit.
                    if tx
                        .users()
                        .get_password_hash_locked(user_id)
                        .await?
                        .is_none()
                    {
                        let _ = tx.rollback().await;
                        return Ok(());
                    }

                    // Single-live-token policy: revoke all prior tokens for this user
                    // before issuing a fresh one, so N rapid requests leave exactly one
                    // valid token instead of N simultaneously valid live tokens.
                    if let Err(e) = tx.tokens().delete_user_password_reset_tokens(user_id).await {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    let insert_res = tx
                        .tokens()
                        .create_password_reset_token(user_id, &token_hash, expires_at)
                        .await;

                    if let Err(e) = insert_res {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    let outbox_res = tx
                        .outbox()
                        .insert_outbox(
                            &normalized_email,
                            crate::db::models::EMAIL_TYPE_PASSWORD_RESET,
                            payload_json,
                        )
                        .await;

                    if let Err(e) = outbox_res {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }

                    tx.commit().await?;

                    Ok(())
                }
            })
            .await;

            match reset_result {
                Ok(()) => self.dispatcher.on_outbox_committed().await,
                Err(err) => {
                    tracing::error!(err = %err, "registered password reset request failed");
                }
            }
        } else {
            self.run_dummy_reset_work(&normalized_email, payload_user_id, payload_json)
                .await;
        }

        Ok(())
    }

    // ─── Reset password ───────────────────────────────────────────────────────

    /// Consume a reset token and set a new password.
    ///
    /// Performance & Security:
    /// Atomically consumes token via DELETE RETURNING before computing Argon2id hash
    /// with zero open DB connection, eliminating pool starvation and CPU exhaustion DoS.
    /// Marks the email verified on success: the reset link proves mailbox possession.
    /// On a previously unverified account, untrusted OAuth identities are unlinked
    /// in the same locked transaction. Revokes ALL remaining reset tokens, pending
    /// 2FA challenges, and sessions for the user on success.
    pub async fn reset_password(&self, token: &str, new_password: &str) -> AppResult<()> {
        validate_password(new_password, &self.config)?;
        let token_hash = hash_token(token)?;

        let consumed = self
            .store
            .tokens()
            .consume_password_reset_token(&token_hash)
            .await?;

        let consumed = match consumed {
            None => return Err(AppError::InvalidToken),
            Some(token) => token,
        };

        let user_id = consumed.user_id;

        if consumed.expires_at < Utc::now() {
            return Err(AppError::TokenExpired);
        }

        // Token consumed. Zero DB connection held during CPU-intensive hashing.
        let config = Arc::clone(&self.config);
        let pw = new_password.to_string();
        let new_hash = tokio::task::spawn_blocking(move || hash_password(&pw, &config))
            .await
            .map_err(|_| AppError::Internal)??;

        let store = self.store.clone();
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let new_hash = new_hash.clone();
            async move {
                let mut tx = store.begin().await?;
                if !tx.is_transactional() {
                    let _ = tx.rollback().await;
                    return Err(AppError::TransactionNotSupported);
                }

                // Before the `users` lock: redemption takes the challenge row first and the
                // `users` row second, so this order keeps reset and an in-flight verify from
                // deadlocking on the same two resources.
                if let Err(e) = tx.totp().delete_two_factor_tokens_for_user(user_id).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                // Serialize concurrent resets for this user: the locked read
                // orders two simultaneously consumed tokens deterministically
                // instead of racing the final `UPDATE users` (last-writer-wins on
                // identical cost), proves the user still exists, and records
                // whether the account was already verified.
                let was_verified = match tx.users().get_email_verified_locked(user_id).await {
                    Ok(Some(verified)) => verified,
                    Ok(None) => {
                        let _ = tx.rollback().await;
                        return Err(AppError::InvalidToken);
                    }
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                };

                if let Err(e) = tx.users().update_password_hash(user_id, &new_hash).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                // The reset link was delivered to the mailbox, so redeeming it proves
                // possession: clear the verification requirement in the same locked
                // transaction. This is the unblock for accounts whose verification
                // link expired or was lost.
                if let Err(e) = tx.users().set_email_verified(user_id, true).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                if !was_verified {
                    // Previously unverified account: an OAuth identity could only
                    // have been provisioned from an unverified email claim, so unlink
                    // it once the mailbox is proven. Sessions are revoked below on
                    // every password reset.
                    if let Err(e) = unlink_untrusted_oauth_accounts(&mut *tx, user_id).await {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                }

                // Invalidate ALL remaining reset tokens for this user
                if let Err(e) = tx.tokens().delete_user_password_reset_tokens(user_id).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                // Invalidate ALL sessions for this user upon password change
                if let Err(e) = tx.sessions().delete_user_sessions(user_id).await {
                    let _ = tx.rollback().await;
                    return Err(e);
                }

                tracing::info!(
                    event = "all_sessions_invalidated",
                    user_id = %user_id,
                    triggered_by = "password_change",
                );

                tx.commit().await?;
                Ok(())
            }
        })
        .await
    }
}

impl AuthService for AuthServiceImpl {
    async fn signup(&self, email: &str, password: &str) -> AppResult<()> {
        self.signup(email, password).await
    }

    async fn login(&self, email: &str, password: &str) -> AppResult<Uuid> {
        self.login(email, password).await
    }

    async fn logout(&self, session_id: &str) -> AppResult<()> {
        self.logout(session_id).await
    }

    async fn verify_email(&self, token: &str) -> AppResult<()> {
        self.verify_email(token).await
    }

    async fn resend_verification(&self, email: &str) -> AppResult<()> {
        self.resend_verification(email).await
    }

    async fn request_password_reset(&self, email: &str) -> AppResult<()> {
        self.request_password_reset(email).await
    }

    async fn reset_password(&self, token: &str, new_password: &str) -> AppResult<()> {
        self.reset_password(token, new_password).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::EmailSender;
    #[cfg(feature = "postgres")]
    use sqlx::{PgPool, Row, postgres::PgPoolOptions};
    #[cfg(feature = "postgres")]
    use std::sync::Mutex;

    #[cfg(feature = "postgres")]
    fn create_test_service() -> AuthServiceImpl {
        let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let config = Arc::new(AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
            // No sender in this fixture: the verification requirement is
            // what the construction guard rejects, and these tests need a service.
            require_email_verification: false,
            ..Default::default()
        });
        // Worker-free: these tests never deliver, and a detached dispatcher would spawn the
        // production worker against whatever `postgres://localhost/test` resolves to.
        let dispatcher = Arc::new(EmailDispatcher::new_blocking(
            None,
            std::time::Duration::from_secs(10),
        ));
        AuthServiceImpl::new(store, config, dispatcher).expect("test service")
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_auth_service_new_rejects_invalid_config() {
        let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let invalid_config = Arc::new(AppConfig {
            argon2_m_cost: 1000,
            ..Default::default()
        });
        let dispatcher = Arc::new(EmailDispatcher::new(
            None,
            std::time::Duration::from_secs(10),
        ));
        let res = AuthServiceImpl::new(store, invalid_config, dispatcher);
        assert!(matches!(res, Err(AppError::Config(_))));
    }

    /// The only rejected cell of the verification × sender matrix is
    /// (required, absent): the secure default must fail loudly instead of
    /// auto-disabling verification.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn construction_requires_a_sender_only_when_verification_is_on() {
        let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool));
        let sender: crate::email::hook::SharedEmailSender = Arc::new(ArcCapturingSender::default());

        for (verification, sender_on, builds) in [
            (true, true, true),
            (true, false, false),
            (false, true, true),
            (false, false, true),
        ] {
            let config = Arc::new(AppConfig {
                argon2_m_cost: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
                require_email_verification: verification,
                ..Default::default()
            });
            let dispatcher = Arc::new(EmailDispatcher::new_blocking(
                sender_on.then(|| Arc::clone(&sender)),
                std::time::Duration::from_secs(10),
            ));
            let result = AuthServiceImpl::new(Arc::clone(&store), config, dispatcher);
            assert_eq!(
                result.is_ok(),
                builds,
                "verification={verification} sender={sender_on}"
            );
            if let Err(err) = result {
                assert!(matches!(
                    err,
                    AppError::Config(ConfigError::InvalidValue {
                        field: "require_email_verification",
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn authenticated_login_debug_redacts_credential_hash() {
        let proof = AuthenticatedLogin {
            user_id: Uuid::new_v4(),
            credential_hash: "argon2id$v=19$m=65536,t=3,p=4$salt$hash".to_string(),
        };
        let rendered = format!("{proof:?}");
        assert!(!rendered.contains("argon2id"));
        assert!(rendered.contains("[redacted]"));
    }

    #[derive(Clone, Default)]
    #[cfg(feature = "postgres")]
    struct ArcCapturingSender {
        verification_calls: Arc<Mutex<Vec<VerificationEmailPayload>>>,
        reset_calls: Arc<Mutex<Vec<PasswordResetEmailPayload>>>,
        /// Notified after each send, so tests never poll or sleep for detached dispatch.
        sent: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    #[cfg(feature = "postgres")]
    impl EmailSender for ArcCapturingSender {
        async fn send_verification_email(
            &self,
            payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.verification_calls.lock().unwrap().push(payload);
            self.sent.notify_one();
            Ok(())
        }

        async fn send_password_reset_email(
            &self,
            payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.reset_calls.lock().unwrap().push(payload);
            self.sent.notify_one();
            Ok(())
        }
    }

    /// Mailer that blocks until `release` is notified — a slow mailer the request path
    /// must never wait for.
    #[derive(Clone)]
    struct GatedSender {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        completed: Arc<tokio::sync::Notify>,
        delivered: Arc<std::sync::atomic::AtomicBool>,
    }

    impl GatedSender {
        fn new() -> Self {
            Self {
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
                completed: Arc::new(tokio::sync::Notify::new()),
                delivered: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }

        async fn send_gated(&self) {
            self.entered.notify_one();
            self.release.notified().await;
            self.delivered
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.completed.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl EmailSender for GatedSender {
        async fn send_verification_email(
            &self,
            _payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.send_gated().await;
            Ok(())
        }

        async fn send_password_reset_email(
            &self,
            _payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.send_gated().await;
            Ok(())
        }
    }

    #[cfg(feature = "postgres")]
    struct DbTestContext {
        service: AuthServiceImpl,
        pool: PgPool,
        sender: ArcCapturingSender,
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }

    #[cfg(feature = "postgres")]
    impl DbTestContext {
        /// Awaits a delivery signal, reporting the outbox batch error that made delivery
        /// impossible instead of only the elapsed deadline.
        async fn await_delivery(&self, what: &str, signal: impl std::future::Future<Output = ()>) {
            match tokio::time::timeout(std::time::Duration::from_secs(5), signal).await {
                Ok(()) => {}
                Err(elapsed) => match self.service.dispatcher.inline_delivery_error() {
                    Some(err) => panic!("{what}: inline outbox batch failed: {err}"),
                    None => panic!("{what}: {elapsed}"),
                },
            }
        }
    }

    // Unique generated password per call: no hard-coded credential material in tests.
    #[cfg(feature = "postgres")]
    fn fixture_password() -> String {
        format!("Fixture-{}-Aa1!", Uuid::new_v4().simple())
    }

    #[cfg(feature = "postgres")]
    async fn setup_db_context() -> Option<DbTestContext> {
        let guard = crate::db::DB_TEST_LOCK.lock().await;
        dotenvy::dotenv().ok();
        let url = db_test_url()?;
        // Runs the embedded migrations, so a bare Postgres (CI service container) is enough.
        let pool = crate::db::init_pool_with_options(
            &url,
            crate::db::DbPoolOptions {
                max_connections: 5,
                min_connections: 1,
                ..Default::default()
            },
        )
        .await
        .expect("DATABASE_URL is set, so the DB-backed test must connect");
        // Same global claim as the integration binaries: a prior run's claimable rows would
        // otherwise reach this test's capturing sender.
        crate::db::outbox::discard_claimable_outbox(&pool)
            .await
            .expect("clear claimable outbox residue");
        let config = Arc::new(AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
            ..Default::default()
        });
        let sender = ArcCapturingSender::default();
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let dispatcher = Arc::new(
            EmailDispatcher::new_blocking(
                Some(Arc::new(sender.clone())),
                std::time::Duration::from_secs(10),
            )
            .with_store(Arc::clone(&store)),
        );
        let service = AuthServiceImpl::new(Arc::clone(&store), config, dispatcher).ok()?;
        Some(DbTestContext {
            service,
            pool,
            sender,
            _guard: guard,
        })
    }

    /// Returns `DATABASE_URL`, or skips loudly. In CI the variable is mandatory, so a
    /// missing value fails the run instead of silently reporting green.
    #[cfg(feature = "postgres")]
    fn db_test_url() -> Option<String> {
        match std::env::var("DATABASE_URL") {
            Ok(url) => Some(url),
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
                );
                eprintln!("SKIP: DB-backed auth tests need DATABASE_URL");
                None
            }
        }
    }

    #[test]
    fn validate_email_accepts_valid_formats() {
        assert!(validate_email("user@example.com").is_ok());
        assert!(validate_email("user.name+tag@example.co.uk").is_ok());
        assert!(validate_email("admin@sub.domain.org").is_ok());
    }

    #[test]
    fn validate_email_handles_whitespace() {
        assert!(validate_email("  user@example.com  ").is_ok());
        assert!(validate_email("\tuser@domain.com\n").is_ok());
    }

    #[test]
    fn validate_email_rejects_invalid_formats() {
        assert!(matches!(validate_email(""), Err(AppError::InvalidEmail)));
        assert!(matches!(validate_email("   "), Err(AppError::InvalidEmail)));
        assert!(matches!(
            validate_email("plainaddress"),
            Err(AppError::InvalidEmail)
        ));
        assert!(matches!(
            validate_email("@missinglocal.com"),
            Err(AppError::InvalidEmail)
        ));
        assert!(matches!(
            validate_email("missingdomain@"),
            Err(AppError::InvalidEmail)
        ));
        assert!(matches!(
            validate_email("missingdot@domain"),
            Err(AppError::InvalidEmail)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn validate_password_accepts_valid_passwords() {
        let service = create_test_service();
        assert!(validate_password("correct-horse-battery-staple", &service.config).is_ok());
        assert!(validate_password("SecurePass#2026!", &service.config).is_ok());
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn validate_password_counts_unicode_code_points() {
        let service = create_test_service();
        assert!(validate_password("🦀🦀🦀🦀🦀🦀🦀🦀", &service.config).is_ok());
        assert!(matches!(
            validate_password("🦀🦀🦀🦀🦀🦀🦀", &service.config),
            Err(AppError::PasswordTooShort)
        ));
        assert!(matches!(
            validate_password("1234567", &service.config),
            Err(AppError::PasswordTooShort)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn validate_password_enforces_max_length_128() {
        let service = create_test_service();
        let exact_128 = "a".repeat(128);
        assert!(validate_password(&exact_128, &service.config).is_ok());

        let over_128 = "a".repeat(129);
        assert!(matches!(
            validate_password(&over_128, &service.config),
            Err(AppError::PasswordTooLong)
        ));

        let unicode_128 = "🦀".repeat(128);
        assert!(validate_password(&unicode_128, &service.config).is_ok());

        let unicode_129 = "🦀".repeat(129);
        assert!(matches!(
            validate_password(&unicode_129, &service.config),
            Err(AppError::PasswordTooLong)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn validate_password_rejects_common_passwords() {
        let service = create_test_service();
        assert!(matches!(
            validate_password("password", &service.config),
            Err(AppError::PasswordTooCommon)
        ));
        assert!(matches!(
            validate_password("12345678", &service.config),
            Err(AppError::PasswordTooCommon)
        ));
        assert!(matches!(
            validate_password("PASSWORD", &service.config),
            Err(AppError::PasswordTooCommon)
        ));
        assert!(matches!(
            validate_password("Admin1234", &service.config),
            Err(AppError::PasswordTooCommon)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_revokes_the_session_and_is_idempotent() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let email = format!("logout_{}@example.com", Uuid::new_v4());
        ctx.service
            .signup(&email, &fixture_password())
            .await
            .expect("signup");
        let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&ctx.pool)
            .await
            .expect("user row");

        let sessions = crate::session::SessionService::new(
            Arc::clone(ctx.service.store()),
            Arc::new(crate::config::Config::default()),
        );
        let (_session, raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("session");
        let token_hash = crate::session::SessionService::hash_raw_id(&raw_id);

        async fn logout_through_trait<T: AuthService>(svc: &T, raw_id: &str) {
            svc.logout(raw_id).await.expect("logout");
        }
        logout_through_trait(&ctx.service, &raw_id).await;

        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                .bind(&token_hash)
                .fetch_one(&ctx.pool)
                .await
                .expect("count sessions");
        assert_eq!(remaining, 0, "logout must delete the session row");

        ctx.service
            .logout(&raw_id)
            .await
            .expect("second logout is idempotent");
        ctx.service
            .logout("")
            .await
            .expect("an empty token is an absent session");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_propagates_store_error() {
        let pool = PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/postgres")
            .expect("lazy pool");
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool));
        let service = AuthServiceImpl::new(
            store,
            Arc::new(AppConfig {
                argon2_m_cost: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
                require_email_verification: false,
                ..Default::default()
            }),
            Arc::new(EmailDispatcher::new_blocking(
                None,
                std::time::Duration::from_secs(10),
            )),
        )
        .expect("test service");

        assert!(service.logout("deadbeef").await.is_err());
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_token_replay_prevention() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("replay_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";

        // Sign up user
        ctx.service.signup(&email, password).await.unwrap();

        // Delivery is detached: wait for the sender signal instead of racing a sleep.
        ctx.await_delivery(
            "verification email must be dispatched",
            ctx.sender.sent.notified(),
        )
        .await;

        let token = {
            let calls = ctx.sender.verification_calls.lock().unwrap();
            let call = calls
                .iter()
                .find(|c| c.to == email)
                .expect("token dispatched");
            call.token.clone()
        };

        // First verification succeeds
        let res1 = ctx.service.verify_email(&token).await;
        assert!(res1.is_ok(), "first verification must succeed: {:?}", res1);

        // Second verification with same token fails (single-use / replay prevention)
        let res2 = ctx.service.verify_email(&token).await;
        assert!(
            matches!(res2, Err(AppError::InvalidToken)),
            "second verification must fail with InvalidToken: {:?}",
            res2
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn concurrent_double_consume_verification_token() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("concurrent_{}@example.com", Uuid::new_v4());
        ctx.service
            // Test-only fixture password, never a production secret.
            // codeql[rust/hard-coded-cryptographic-value]
            .signup(&email, "SecurePassword123!")
            .await
            .unwrap();

        ctx.await_delivery(
            "verification email must be dispatched",
            ctx.sender.sent.notified(),
        )
        .await;

        let token = {
            let calls = ctx.sender.verification_calls.lock().unwrap();
            let call = calls
                .iter()
                .find(|c| c.to == email)
                .expect("token dispatched");
            call.token.clone()
        };

        // Both consumers race the same DELETE RETURNING: exactly one wins.
        let (first, second) = tokio::join!(
            ctx.service.verify_email(&token),
            ctx.service.verify_email(&token)
        );
        let oks = usize::from(first.is_ok()) + usize::from(second.is_ok());
        assert_eq!(oks, 1, "exactly one concurrent consume must succeed");
        for res in [&first, &second] {
            if let Err(e) = res {
                assert!(
                    matches!(e, AppError::InvalidToken),
                    "loser must see InvalidToken, got: {e:?}"
                );
            }
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn concurrent_verify_and_resend_never_surface_database_errors() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let config = Arc::clone(&ctx.service.config);

        for attempt in 0..20 {
            let email = format!("verify_resend_{attempt}_{}@example.com", Uuid::new_v4());
            let password_hash = hash_password(&fixture_password(), &config).unwrap();
            let row = sqlx::query(
                "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
            )
            .bind(&email)
            .bind(&password_hash)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
            let user_id: Uuid = row.get("id");
            let (raw_token, token_hash) = generate_token();
            let future_time = Utc::now() + chrono::Duration::hours(1);
            sqlx::query(
                "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(&token_hash[..])
            .bind(user_id)
            .bind(future_time)
            .execute(&ctx.pool)
            .await
            .unwrap();

            let (verified, resent) = tokio::join!(
                ctx.service.verify_email(&raw_token),
                ctx.service.resend_verification(&email)
            );
            assert!(
                resent.is_ok(),
                "resend must never surface a database error: {resent:?}"
            );
            assert!(
                matches!(verified, Ok(()) | Err(AppError::InvalidToken)),
                "verify must report only success or InvalidToken, got: {verified:?}"
            );

            let is_verified: bool =
                sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_one(&ctx.pool)
                    .await
                    .unwrap();
            assert_eq!(
                is_verified,
                verified.is_ok(),
                "verification state must match the verify outcome"
            );
            let live_tokens: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM verification_tokens WHERE user_id = $1")
                    .bind(user_id)
                    .fetch_one(&ctx.pool)
                    .await
                    .unwrap();
            assert_eq!(
                live_tokens, 1,
                "resend must leave exactly one live verification token"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn concurrent_double_consume_reset_token() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("concurrent_reset_{}@example.com", Uuid::new_v4());
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&fixture_password(), &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let (raw_token, token_hash) = generate_token();
        let future_time = Utc::now() + chrono::Duration::hours(1);
        sqlx::query(
            "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&token_hash[..])
        .bind(user_id)
        .bind(future_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        // Same token raced concurrently: exactly one DELETE RETURNING wins.
        // Distinct passwords identify the winner via login.
        let pw_a = fixture_password();
        let pw_b = fixture_password();
        let (first, second) = tokio::join!(
            ctx.service.reset_password(&raw_token, &pw_a),
            ctx.service.reset_password(&raw_token, &pw_b)
        );
        let oks = usize::from(first.is_ok()) + usize::from(second.is_ok());
        assert_eq!(oks, 1, "exactly one concurrent reset must succeed");
        for res in [&first, &second] {
            if let Err(e) = res {
                assert!(
                    matches!(e, AppError::InvalidToken),
                    "loser must see InvalidToken, got: {e:?}"
                );
            }
        }

        let login_a = ctx.service.login(&email, &pw_a).await.is_ok();
        let login_b = ctx.service.login(&email, &pw_b).await.is_ok();
        assert!(
            login_a ^ login_b,
            "exactly one of the two passwords must verify"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn concurrent_dual_reset_tokens_leave_one_password_and_no_live_tokens() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("dual_reset_{}@example.com", Uuid::new_v4());
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&fixture_password(), &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        // Two distinct valid tokens. Both deletes target different rows, but a completed
        // reset blanket-deletes the user's remaining tokens, so whether the second call
        // still finds its own token is a race.
        let (raw_tok1, hash1) = generate_token();
        let (raw_tok2, hash2) = generate_token();
        let future_time = Utc::now() + chrono::Duration::hours(1);
        for h in [&hash1, &hash2] {
            sqlx::query(
                "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(&h[..])
            .bind(user_id)
            .bind(future_time)
            .execute(&ctx.pool)
            .await
            .unwrap();
        }

        // Same new password on both sides pins a fully deterministic outcome.
        let new_password = fixture_password();
        let (first, second) = tokio::join!(
            ctx.service.reset_password(&raw_tok1, &new_password),
            ctx.service.reset_password(&raw_tok2, &new_password)
        );

        // A completed reset invalidates every remaining reset token for the user. Both
        // interleavings are valid: both tokens can be consumed before either commits, or
        // the winner can invalidate the loser's token first. At least one reset must
        // succeed and a loser must fail as an already-consumed token, never as a stale
        // credential.
        assert!(
            first.is_ok() || second.is_ok(),
            "at least one reset must succeed: {first:?} / {second:?}"
        );
        for result in [&first, &second] {
            if let Err(error) = result {
                assert!(
                    matches!(error, &AppError::InvalidToken),
                    "a losing concurrent reset must report a consumed token, got {error:?}"
                );
            }
        }

        // No tokens survive and the single final password verifies.
        let count_row =
            sqlx::query("SELECT COUNT(*) as cnt FROM password_reset_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let cnt: i64 = count_row.get("cnt");
        assert_eq!(cnt, 0, "no reset tokens must survive concurrent consume");
        assert_eq!(
            ctx.service.login(&email, &new_password).await.unwrap(),
            user_id
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_token_expiry_rejection() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("expired_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(password, &config).unwrap();

        let row =
            sqlx::query("INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id")
                .bind(&email)
                .bind(&password_hash)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let user_id: Uuid = row.get("id");

        let (raw_token, token_hash) = generate_token();
        let past_time = Utc::now() - chrono::Duration::hours(2);

        sqlx::query(
            "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&token_hash[..])
        .bind(user_id)
        .bind(past_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        let res = ctx.service.verify_email(&raw_token).await;
        assert!(
            matches!(res, Err(AppError::TokenExpired)),
            "expired token must be rejected with TokenExpired: {:?}",
            res
        );

        // Verify expired token was cleaned/deleted from the database
        let count_row =
            sqlx::query("SELECT COUNT(*) as cnt FROM verification_tokens WHERE token_hash = $1")
                .bind(&token_hash[..])
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let cnt: i64 = count_row.get("cnt");
        assert_eq!(cnt, 0, "expired token must be deleted from DB");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_unverified_email_login_block() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("unverified_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(password, &config).unwrap();

        // Insert unverified user
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        // Correct password on unverified account: generic credential failure.
        let res = ctx.service.login(&email, password).await;
        assert!(
            matches!(res, Err(AppError::InvalidCredentials)),
            "login must fail generically when unverified: {:?}",
            res
        );

        // Mark verified
        sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
            .bind(user_id)
            .execute(&ctx.pool)
            .await
            .unwrap();

        // Now login succeeds
        let res = ctx.service.login(&email, password).await;
        assert_eq!(res.unwrap(), user_id);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn unregistered_resend_equalises_work_without_side_effects() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let ghost_email = format!("ghost_{}@example.com", Uuid::new_v4());
        let counter_before = ctx.service.dummy_resend_count.load(Ordering::SeqCst);
        let completed_before = ctx
            .service
            .dummy_resend_completed_count
            .load(Ordering::SeqCst);
        ctx.service.resend_verification(&ghost_email).await.unwrap();
        assert_eq!(
            ctx.service.dummy_resend_count.load(Ordering::SeqCst) - counter_before,
            1,
            "unregistered resend must run the equalising work once"
        );
        assert_eq!(
            ctx.service
                .dummy_resend_completed_count
                .load(Ordering::SeqCst)
                - completed_before,
            1,
            "unregistered resend must complete the equalising work once"
        );
        assert_eq!(
            ctx.sender.verification_calls.lock().unwrap().len(),
            0,
            "unregistered resend must send no mail"
        );
        let outbox_row =
            sqlx::query("SELECT COUNT(*) AS cnt FROM email_outbox WHERE recipient = $1")
                .bind(&ghost_email)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(
            outbox_row.get::<i64, _>("cnt"),
            0,
            "dummy outbox row must be rolled back"
        );
    }

    #[cfg(feature = "postgres")]
    async fn seed_verified_user(ctx: &DbTestContext, email: &str, hash: &str) -> Uuid {
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(email)
        .bind(hash)
        .fetch_one(&ctx.pool)
        .await
        .expect("seed user");
        row.get("id")
    }

    #[cfg(feature = "postgres")]
    async fn stored_hash(ctx: &DbTestContext, user_id: Uuid) -> String {
        sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("read stored hash")
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_rehashes_a_hash_from_older_argon2_params() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let email = format!("rehash_{}@example.com", Uuid::new_v4());
        let password = fixture_password();
        // Cheaper than the service's configured parameters.
        let old_hash =
            crate::crypto::argon2::hash_password_with_params(&password, 8192, 1, 1).unwrap();
        let user_id = seed_verified_user(&ctx, &email, &old_hash).await;

        let proof = ctx
            .service
            .login_with_proof(&email, &password)
            .await
            .expect("login succeeds");

        let stored = stored_hash(&ctx, user_id).await;
        let config = &ctx.service.config;
        assert!(
            stored.starts_with(&format!(
                "$argon2id$v=19$m={},t={},p={}$",
                config.argon2_m_cost, config.argon2_t_cost, config.argon2_p_cost
            )),
            "stored hash must converge to the configured params: {stored}"
        );
        assert_eq!(
            proof.credential_hash, stored,
            "the credential proof must be the live post-update hash"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn wrong_password_never_rehashes() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let email = format!("norehash_{}@example.com", Uuid::new_v4());
        let password = fixture_password();
        let old_hash =
            crate::crypto::argon2::hash_password_with_params(&password, 8192, 1, 1).unwrap();
        let user_id = seed_verified_user(&ctx, &email, &old_hash).await;

        let result = ctx
            .service
            .login_with_proof(&email, &fixture_password())
            .await;

        assert!(matches!(result, Err(AppError::InvalidCredentials)));
        assert_eq!(
            stored_hash(&ctx, user_id).await,
            old_hash,
            "a failed verify must not touch the stored hash"
        );
    }

    /// A password reset committing after the verify but before the rehash write must win:
    /// the CAS fails, no credential proof is returned, and the reset's hash survives.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn rehash_losing_the_cas_issues_no_credential() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let email = format!("cas_{}@example.com", Uuid::new_v4());
        let password = fixture_password();
        let verified_hash =
            crate::crypto::argon2::hash_password_with_params(&password, 8192, 1, 1).unwrap();
        let user_id = seed_verified_user(&ctx, &email, &verified_hash).await;

        // The concurrent reset commits a new hash after verification.
        let reset_hash = hash_password(&password, &ctx.service.config).unwrap();
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(&reset_hash)
            .bind(user_id)
            .execute(&ctx.pool)
            .await
            .expect("simulate concurrent reset");

        let result = ctx
            .service
            .rehash_if_stale(user_id, &verified_hash, &password)
            .await;

        assert!(
            matches!(result, Err(AppError::InvalidCredentials)),
            "a stale proof must not yield a credential: {result:?}"
        );
        assert_eq!(
            stored_hash(&ctx, user_id).await,
            reset_hash,
            "the concurrent reset's hash must survive the lost CAS"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_failures_are_indistinguishable() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("oracle_{}@example.com", Uuid::new_v4());
        let password = fixture_password();
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&password, &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let unusable_email = format!("oauth_{}@example.com", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true)",
        )
        .bind(&unusable_email)
        .bind(crate::db::models::OAUTH_UNUSABLE_PASSWORD_HASH)
        .execute(&ctx.pool)
        .await
        .unwrap();

        // No proof is minted for the formerly-correct-password case.
        let proof = ctx.service.login_with_proof(&email, &password).await;
        assert!(matches!(proof, Err(AppError::InvalidCredentials)));

        let shape = |res: &AppResult<Uuid>| match res {
            Err(err) => (err.status_code(), err.error_code(), err.response_message()),
            Ok(_) => panic!("login must fail: {res:?}"),
        };

        let wrong_password = fixture_password();
        let correct_unverified = ctx.service.login(&email, &password).await;
        let wrong = ctx.service.login(&email, &wrong_password).await;
        let unknown = ctx
            .service
            .login(&format!("nobody_{}@example.com", Uuid::new_v4()), &password)
            .await;
        let unusable = ctx.service.login(&unusable_email, &password).await;

        let expected = shape(&correct_unverified);
        assert_eq!(shape(&wrong), expected, "wrong password must match");
        assert_eq!(shape(&unknown), expected, "unknown email must match");
        assert_eq!(shape(&unusable), expected, "unusable hash must match");
        assert!(matches!(
            &correct_unverified,
            Err(AppError::InvalidCredentials)
        ));

        // Verified: the same correct password succeeds, padded/mixed-case too.
        sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
            .bind(user_id)
            .execute(&ctx.pool)
            .await
            .unwrap();
        let padded = format!("  {}  ", email.to_uppercase());
        assert_eq!(
            ctx.service.login(&padded, &password).await.unwrap(),
            user_id
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_anti_enumeration_signup_and_reset() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("antienum_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";

        // First signup returns Ok(())
        let res1 = ctx.service.signup(&email, password).await;
        assert!(res1.is_ok());

        // Duplicate signup returns Ok(()) without error leak
        let res2 = ctx.service.signup(&email, password).await;
        assert!(res2.is_ok(), "duplicate signup must return Ok(())");

        // Request reset for non-existent email returns Ok(())
        let res3 = ctx
            .service
            .request_password_reset("nonexistent_user_99999@example.com")
            .await;
        assert!(
            res3.is_ok(),
            "unknown email reset request must return Ok(())"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn unregistered_reset_equalises_work_without_side_effects() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        // Unregistered: dummy work runs once, nothing persists or sends.
        let ghost_email = format!("ghost_{}@example.com", Uuid::new_v4());
        let counter_before = ctx.service.dummy_reset_count.load(Ordering::SeqCst);
        let completed_before = ctx
            .service
            .dummy_reset_completed_count
            .load(Ordering::SeqCst);
        ctx.service
            .request_password_reset(&ghost_email)
            .await
            .unwrap();
        assert_eq!(
            ctx.service.dummy_reset_count.load(Ordering::SeqCst) - counter_before,
            1,
            "unregistered reset must run the equalising work once"
        );
        assert_eq!(
            ctx.service
                .dummy_reset_completed_count
                .load(Ordering::SeqCst)
                - completed_before,
            1,
            "unregistered reset must complete the equalising work once"
        );
        assert_eq!(
            ctx.sender.reset_calls.lock().unwrap().len(),
            0,
            "unregistered reset must send no mail"
        );
        let outbox_row =
            sqlx::query("SELECT COUNT(*) AS cnt FROM email_outbox WHERE recipient = $1")
                .bind(&ghost_email)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(
            outbox_row.get::<i64, _>("cnt"),
            0,
            "dummy outbox row must be rolled back"
        );

        // Mixed-case unregistered request equalises identically.
        let counter_before = ctx.service.dummy_reset_count.load(Ordering::SeqCst);
        let completed_before = ctx
            .service
            .dummy_reset_completed_count
            .load(Ordering::SeqCst);
        ctx.service
            .request_password_reset(&ghost_email.to_uppercase())
            .await
            .unwrap();
        assert_eq!(
            ctx.service.dummy_reset_count.load(Ordering::SeqCst) - counter_before,
            1,
            "mixed-case unregistered reset must run the equalising work once"
        );
        assert_eq!(
            ctx.service
                .dummy_reset_completed_count
                .load(Ordering::SeqCst)
                - completed_before,
            1,
            "mixed-case unregistered reset must complete the equalising work once"
        );

        // Registered: no dummy work, exactly one token and one dispatch.
        let email = format!("real_reset_{}@example.com", Uuid::new_v4());
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&fixture_password(), &config).unwrap();
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let counter_before = ctx.service.dummy_reset_count.load(Ordering::SeqCst);
        let completed_before = ctx
            .service
            .dummy_reset_completed_count
            .load(Ordering::SeqCst);
        ctx.service.request_password_reset(&email).await.unwrap();
        ctx.await_delivery(
            "registered reset email must be dispatched",
            ctx.sender.sent.notified(),
        )
        .await;
        assert_eq!(
            ctx.service.dummy_reset_count.load(Ordering::SeqCst) - counter_before,
            0,
            "registered reset must not run dummy work"
        );
        assert_eq!(
            ctx.service
                .dummy_reset_completed_count
                .load(Ordering::SeqCst)
                - completed_before,
            0,
            "registered reset must not complete dummy work"
        );
        let token_row =
            sqlx::query("SELECT COUNT(*) AS cnt FROM password_reset_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(token_row.get::<i64, _>("cnt"), 1);
        assert_eq!(ctx.sender.reset_calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_password_reset_revokes_all_tokens() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("reset_revoke_{}@example.com", Uuid::new_v4());
        let old_password = "OldSecurePassword123!";
        let new_password = "NewSecurePassword456!";
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(old_password, &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        // Insert two distinct reset tokens for this user
        let (raw_tok1, hash1) = generate_token();
        let (raw_tok2, hash2) = generate_token();
        let future_time = Utc::now() + chrono::Duration::hours(1);

        sqlx::query(
            "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&hash1[..])
        .bind(user_id)
        .bind(future_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&hash2[..])
        .bind(user_id)
        .bind(future_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        // Reset password using token 1
        let res = ctx.service.reset_password(&raw_tok1, new_password).await;
        assert!(res.is_ok(), "reset_password with token 1 must succeed");

        // Token 2 must now be invalid because ALL tokens for the user were revoked
        let res2 = ctx
            .service
            .reset_password(&raw_tok2, "AnotherPassword789!")
            .await;
        assert!(
            matches!(res2, Err(AppError::InvalidToken)),
            "token 2 must be revoked upon reset: {:?}",
            res2
        );

        // Login with old password fails
        let old_login = ctx.service.login(&email, old_password).await;
        assert!(matches!(old_login, Err(AppError::InvalidCredentials)));

        // Login with new password succeeds
        let new_login = ctx.service.login(&email, new_password).await;
        assert_eq!(new_login.unwrap(), user_id);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_replaces_prior_live_token() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("replace_live_{}@example.com", Uuid::new_v4());
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&fixture_password(), &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        // Two sequential reset requests; each dispatch is awaited in turn.
        ctx.service.request_password_reset(&email).await.unwrap();
        ctx.await_delivery(
            "first reset email must be dispatched",
            ctx.sender.sent.notified(),
        )
        .await;
        ctx.service.request_password_reset(&email).await.unwrap();
        ctx.await_delivery(
            "second reset email must be dispatched",
            ctx.sender.sent.notified(),
        )
        .await;

        let (first_token, second_token) = {
            let calls = ctx.sender.reset_calls.lock().unwrap();
            assert_eq!(calls.len(), 2, "both requests must dispatch");
            (calls[0].token.clone(), calls[1].token.clone())
        };

        // Exactly one live token survives: the latest.
        let count_row =
            sqlx::query("SELECT COUNT(*) as cnt FROM password_reset_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let cnt: i64 = count_row.get("cnt");
        assert_eq!(cnt, 1, "only the newest reset token must survive");

        // Superseded token is dead; newest token resets successfully.
        let stale_password = fixture_password();
        let newest_password = fixture_password();
        let stale = ctx
            .service
            .reset_password(&first_token, &stale_password)
            .await;
        assert!(
            matches!(stale, Err(AppError::InvalidToken)),
            "superseded token must be invalid"
        );
        ctx.service
            .reset_password(&second_token, &newest_password)
            .await
            .unwrap();
        assert_eq!(
            ctx.service.login(&email, &newest_password).await.unwrap(),
            user_id
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn concurrent_reset_issuance_leaves_single_live_token() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("race_issue_{}@example.com", Uuid::new_v4());
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&fixture_password(), &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        // Racing issuance: the per-user row lock serializes the DELETE/INSERT
        // pairs, so only one token survives instead of two live tokens.
        let (first, second) = tokio::join!(
            ctx.service.request_password_reset(&email),
            ctx.service.request_password_reset(&email)
        );
        assert!(
            first.is_ok() && second.is_ok(),
            "both racing requests must succeed: {first:?} / {second:?}"
        );

        let count_row =
            sqlx::query("SELECT COUNT(*) as cnt FROM password_reset_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let cnt: i64 = count_row.get("cnt");
        assert_eq!(cnt, 1, "concurrent issuance must leave one live token");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_verify_email_rejects_missing_user() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("missing_user_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(password, &config).unwrap();

        // Insert real user first to satisfy foreign key constraint (user_id REFERENCES users(id) ON DELETE CASCADE)
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let (raw_token, token_hash) = generate_token();
        let future_time = Utc::now() + chrono::Duration::hours(1);

        sqlx::query(
            "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&token_hash[..])
        .bind(user_id)
        .bind(future_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        // In PostgreSQL, verification_tokens.user_id enforces ON DELETE CASCADE.
        // Deleting the user triggers cascade, testing that verify_email cleanly rejects
        // missing/invalidated tokens with InvalidToken without violating DB FK constraints.
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&ctx.pool)
            .await
            .unwrap();

        let res = ctx.service.verify_email(&raw_token).await;
        assert!(
            matches!(res, Err(AppError::InvalidToken)),
            "verify_email must return InvalidToken when user/token does not exist: {:?}",
            res
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_reset_password_rejects_missing_user() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let email = format!("reset_missing_{}@example.com", Uuid::new_v4());
        let password = "SecurePassword123!";
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(password, &config).unwrap();

        // Insert real user first to satisfy foreign key constraint (user_id REFERENCES users(id) ON DELETE CASCADE)
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let (raw_token, token_hash) = generate_token();
        let future_time = Utc::now() + chrono::Duration::hours(1);

        sqlx::query(
            "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&token_hash[..])
        .bind(user_id)
        .bind(future_time)
        .execute(&ctx.pool)
        .await
        .unwrap();

        // In PostgreSQL, password_reset_tokens.user_id enforces ON DELETE CASCADE.
        // Deleting the user triggers cascade, testing that reset_password cleanly rejects
        // missing/invalidated tokens with InvalidToken without violating DB FK constraints.
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&ctx.pool)
            .await
            .unwrap();

        let res = ctx
            .service
            .reset_password(&raw_token, "NewPassword123!")
            .await;
        assert!(
            matches!(res, Err(AppError::InvalidToken)),
            "reset_password must return InvalidToken when user/token does not exist: {:?}",
            res
        );
    }

    /// Builds a service whose dispatcher blocks inside the mailer until released.
    #[cfg(feature = "postgres")]
    fn gated_service(ctx: &DbTestContext, sender: &GatedSender) -> AuthServiceImpl {
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(ctx.pool.clone()));
        let dispatcher = Arc::new(
            EmailDispatcher::new(
                Some(Arc::new(sender.clone())),
                std::time::Duration::from_secs(10),
            )
            .with_store(Arc::clone(&store)),
        );
        AuthServiceImpl::new(store, Arc::clone(&ctx.service.config), dispatcher).unwrap()
    }

    /// Waits for the detached delivery task to reach the mailer.
    async fn wait_mailer_entered(sender: &GatedSender) {
        tokio::time::timeout(std::time::Duration::from_secs(5), sender.entered.notified())
            .await
            .expect("email must be dispatched");
    }

    async fn wait_mailer_delivered(sender: &GatedSender) {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sender.completed.notified(),
        )
        .await
        .expect("detached delivery must complete once released");
        assert!(sender.delivered.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Waits for the detached worker to settle the row it claimed as `sent`.
    ///
    /// The mailer returns before the worker marks the row, and ending the test right there
    /// drops that task: the row stays leased until the next test's dispatcher claims it.
    #[cfg(feature = "postgres")]
    async fn wait_outbox_sent(pool: &PgPool, recipient: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let sent: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM email_outbox WHERE recipient = $1 AND status = 'sent'",
            )
            .bind(recipient)
            .fetch_one(pool)
            .await
            .expect("poll outbox status");
            if sent > 0 {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "detached worker must settle the row it claimed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Regression guard for the signup request path: returning before the mailer does is
    /// the whole point. Re-awaiting the dispatch handle blocks past the 5 s guard.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_returns_before_delivery() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let sender = GatedSender::new();
        let service = gated_service(&ctx, &sender);
        let email = format!("detached_signup_{}@example.com", Uuid::new_v4());

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            service.signup(&email, "SecurePassword123!"),
        )
        .await
        .expect("signup must not wait for the mailer")
        .unwrap();

        wait_mailer_entered(&sender).await;
        assert!(
            !sender.delivered.load(std::sync::atomic::Ordering::SeqCst),
            "signup must return before delivery"
        );

        sender.release.notify_one();
        wait_mailer_delivered(&sender).await;
        wait_outbox_sent(&ctx.pool, &email).await;
    }

    /// Same guard for the password-reset request path.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_returns_before_delivery() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let sender = GatedSender::new();
        let service = gated_service(&ctx, &sender);
        let email = format!("detached_reset_{}@example.com", Uuid::new_v4());
        let password_hash = hash_password("SecurePassword123!", &ctx.service.config).unwrap();

        sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true)",
        )
        .bind(&email)
        .bind(&password_hash)
        .execute(&ctx.pool)
        .await
        .unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            service.request_password_reset(&email),
        )
        .await
        .expect("reset request must not wait for the mailer")
        .unwrap();

        wait_mailer_entered(&sender).await;
        assert!(
            !sender.delivered.load(std::sync::atomic::Ordering::SeqCst),
            "reset request must return before delivery"
        );

        sender.release.notify_one();
        wait_mailer_delivered(&sender).await;
        wait_outbox_sent(&ctx.pool, &email).await;
    }

    // ─── Group B: no-DB early-return guard tests ─────────────────────────────

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_invalid_email_returns_before_db() {
        let service = create_test_service();
        let valid_password = format!("Val1d_{}", Uuid::new_v4());
        let res = service.signup("not-an-email", &valid_password).await;
        assert!(matches!(res, Err(AppError::InvalidEmail)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_normalized_email_too_long_returns_before_db() {
        let service = create_test_service();
        let valid_password = format!("Val1d_{}", Uuid::new_v4());
        // Raw is 185 bytes; each U+0344 expands under NFC, pushing it past 255.
        let email = format!("{}@e.co", "\u{344}".repeat(90));
        let res = service.signup(&email, &valid_password).await;
        assert!(matches!(res, Err(AppError::InvalidEmail)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_short_password_returns_before_db() {
        let service = create_test_service();
        // default password_min_len == 8; dynamic string with length 5 < 8
        let short_password = format!("s_{}", Uuid::new_v4())[..5].to_string();
        let res = service.signup("user@example.com", &short_password).await;
        assert!(matches!(res, Err(AppError::PasswordTooShort)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_invalid_email_returns_before_db() {
        let service = create_test_service();
        let res = service.request_password_reset("not-an-email").await;
        assert!(matches!(res, Err(AppError::InvalidEmail)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn reset_password_short_new_password_returns_before_db() {
        let service = create_test_service();
        // validate_password fires before hash_token; short pw → early return
        let valid_token = "a".repeat(64);
        let short_password = format!("t_{}", Uuid::new_v4())[..4].to_string();
        let res = service.reset_password(&valid_token, &short_password).await;
        assert!(matches!(res, Err(AppError::PasswordTooShort)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn reset_password_malformed_token_returns_before_db() {
        let service = create_test_service();
        // validate_password passes; hash_token rejects malformed token → InvalidToken
        let valid_password = format!("Val1d_{}", Uuid::new_v4());
        let res = service
            .reset_password("not-valid-hex-token", &valid_password)
            .await;
        assert!(matches!(res, Err(AppError::InvalidToken)));
    }

    /// Delivery must complete even when the request future is dropped mid-flight.
    #[tokio::test]
    async fn dispatch_survives_cancelled_request_future() {
        let sender = GatedSender::new();
        let dispatcher = Arc::new(EmailDispatcher::new(
            Some(Arc::new(sender.clone())),
            std::time::Duration::from_secs(10),
        ));
        let payload = VerificationEmailPayload {
            user_id: Uuid::new_v4(),
            to: "user@example.com".into(),
            token: "token".into(),
            url: "https://example.com/auth/verify/email?token=token".into(),
            expires_at: Utc::now(),
        };

        // Mirrors the service call site: the delivery task is spawned before the
        // request future can be dropped.
        let request = tokio::spawn(async move {
            let _ = dispatcher.dispatch_verification(payload).await;
            std::future::pending::<()>().await;
        });

        wait_mailer_entered(&sender).await;
        request.abort();
        assert!(
            request.await.is_err(),
            "request future must have been cancelled"
        );

        sender.release.notify_one();
        wait_mailer_delivered(&sender).await;
    }

    #[test]
    fn normalize_email_canonical_forms_match() {
        let precomposed = normalize_email("  CAF\u{c9}@Example.COM  ");
        let decomposed = normalize_email("CAFE\u{301}@EXAMPLE.COM");
        assert_eq!(precomposed, decomposed);
        assert_eq!(precomposed, "caf\u{e9}@example.com");
        assert_eq!(normalize_email(&precomposed), precomposed);
        assert_eq!(normalize_email("   "), "");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_decomposed_login_precomposed_same_user() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let suffix = Uuid::new_v4().simple();
        let decomposed = format!("cafe\u{301}{suffix}@example.com");
        let precomposed = format!("caf\u{e9}{suffix}@example.com");
        let password = fixture_password();

        ctx.service
            .signup(&decomposed, &password)
            .await
            .expect("signup decomposed");
        let expected: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(normalize_email(&precomposed))
            .fetch_one(&ctx.pool)
            .await
            .expect("stored user");
        sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
            .bind(expected)
            .execute(&ctx.pool)
            .await
            .expect("mark verified");
        let auth = ctx
            .service
            .login_with_proof(&precomposed, &password)
            .await
            .expect("login precomposed");
        assert_eq!(auth.user_id, expected);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_precomposed_login_decomposed_same_user() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let suffix = Uuid::new_v4().simple();
        let precomposed = format!("caf\u{e9}{suffix}@example.com");
        let decomposed = format!("cafe\u{301}{suffix}@example.com");
        let password = fixture_password();

        ctx.service
            .signup(&precomposed, &password)
            .await
            .expect("signup precomposed");
        let expected: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(normalize_email(&decomposed))
            .fetch_one(&ctx.pool)
            .await
            .expect("stored user");
        sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
            .bind(expected)
            .execute(&ctx.pool)
            .await
            .expect("mark verified");
        let auth = ctx
            .service
            .login_with_proof(&decomposed, &password)
            .await
            .expect("login decomposed");
        assert_eq!(auth.user_id, expected);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_and_reset_case_insensitive_lookup() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };

        let raw_email = format!("MiXeD_{}@ExAmPlE.cOm", Uuid::new_v4());
        let password = fixture_password();
        let config = Arc::clone(&ctx.service.config);
        let password_hash = hash_password(&password, &config).unwrap();

        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&raw_email)
        .bind(&password_hash)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        let user_id: Uuid = row.get("id");

        let auth_lower = ctx
            .service
            .login_with_proof(&raw_email.to_lowercase(), &password)
            .await
            .expect("login with lowercase email must succeed");
        assert_eq!(auth_lower.user_id, user_id);

        let auth_upper = ctx
            .service
            .login_with_proof(&raw_email.to_uppercase(), &password)
            .await
            .expect("login with uppercase email must succeed");
        assert_eq!(auth_upper.user_id, user_id);

        ctx.service
            .request_password_reset(&raw_email.to_uppercase())
            .await
            .expect("request_password_reset with uppercase email must succeed");

        let count_row =
            sqlx::query("SELECT COUNT(*) as cnt FROM password_reset_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let cnt: i64 = count_row.get("cnt");
        assert_eq!(
            cnt, 1,
            "password reset token must be created for matched user"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_neutralizes_storage_failures() {
        use crate::db::models::User;
        use crate::db::store::{
            DatabaseStore, OAuthStore, OutboxStore, SessionStore, SharedStateStore, StoreTx,
            TokenStore, TotpStore, UserStore,
        };

        struct StubUsers {
            inner: Arc<dyn DatabaseStore>,
            registered: User,
        }

        #[async_trait::async_trait]
        impl UserStore for StubUsers {
            async fn create_user(
                &self,
                email: &str,
                password_hash: &str,
            ) -> Result<User, AppError> {
                self.inner.users().create_user(email, password_hash).await
            }
            async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
                self.inner.users().get_user_by_id(id).await
            }
            async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
                if email == self.registered.email {
                    return Ok(Some(self.registered.clone()));
                }
                Ok(None)
            }
            async fn set_email_verified(
                &self,
                user_id: Uuid,
                verified: bool,
            ) -> Result<(), AppError> {
                self.inner
                    .users()
                    .set_email_verified(user_id, verified)
                    .await
            }
            async fn update_password_hash(
                &self,
                user_id: Uuid,
                new_hash: &str,
            ) -> Result<(), AppError> {
                self.inner
                    .users()
                    .update_password_hash(user_id, new_hash)
                    .await
            }
            async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
                self.inner.users().delete_user(user_id).await
            }
            async fn get_password_hash_locked(
                &self,
                user_id: Uuid,
            ) -> Result<Option<String>, AppError> {
                self.inner.users().get_password_hash_locked(user_id).await
            }
            async fn get_email_verified_locked(
                &self,
                user_id: Uuid,
            ) -> Result<Option<bool>, AppError> {
                self.inner.users().get_email_verified_locked(user_id).await
            }
        }

        struct FailingBeginStore {
            inner: Arc<dyn DatabaseStore>,
            users: StubUsers,
        }

        impl std::fmt::Debug for FailingBeginStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("FailingBeginStore").finish()
            }
        }

        #[async_trait::async_trait]
        impl DatabaseStore for FailingBeginStore {
            fn backend(&self) -> crate::config::DatabaseBackend {
                self.inner.backend()
            }
            fn users(&self) -> &dyn UserStore {
                &self.users
            }
            fn sessions(&self) -> &dyn SessionStore {
                self.inner.sessions()
            }
            fn tokens(&self) -> &dyn TokenStore {
                self.inner.tokens()
            }
            fn outbox(&self) -> &dyn OutboxStore {
                self.inner.outbox()
            }
            fn oauth(&self) -> &dyn OAuthStore {
                self.inner.oauth()
            }
            fn totp(&self) -> &dyn TotpStore {
                self.inner.totp()
            }
            fn shared_state_store(&self) -> Arc<dyn SharedStateStore> {
                self.inner.shared_state_store()
            }
            async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError> {
                Err(AppError::Internal)
            }
            async fn ping(&self) -> Result<(), AppError> {
                self.inner.ping().await
            }
        }

        let registered_email = format!("registered_{}@example.com", Uuid::new_v4());
        let registered = User {
            id: Uuid::new_v4(),
            email: registered_email.clone(),
            password_hash: "hash".to_string(),
            email_verified: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
        let inner: Arc<dyn DatabaseStore> = Arc::new(crate::db::postgres::PostgresStore::new(pool));
        let store: Arc<dyn DatabaseStore> = Arc::new(FailingBeginStore {
            users: StubUsers {
                inner: Arc::clone(&inner),
                registered,
            },
            inner,
        });
        let config = Arc::new(AppConfig {
            require_email_verification: false,
            ..Default::default()
        });
        let dispatcher = Arc::new(EmailDispatcher::new_blocking(
            None,
            std::time::Duration::from_secs(10),
        ));
        let service =
            AuthServiceImpl::new(store, config, Arc::clone(&dispatcher)).expect("test service");

        let registered_res = service.request_password_reset(&registered_email).await;
        assert!(
            registered_res.is_ok(),
            "registered reset must neutralize storage failure"
        );
        assert!(
            dispatcher.inline_delivery_error().is_none(),
            "dispatcher must not be notified when reset transaction fails"
        );

        let unregistered_res = service
            .request_password_reset(&format!("unknown_{}@example.com", Uuid::new_v4()))
            .await;
        assert!(
            unregistered_res.is_ok(),
            "unregistered reset must neutralize storage failure"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_rejects_non_transactional_store() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::db::models::{EmailOutbox, PasswordResetToken, User, VerificationToken};
        use crate::db::store::{
            DatabaseStore, OAuthStore, OutboxStore, SessionStore, SharedStateStore, StoreTx,
            TokenStore, TotpStore, UserStore,
        };

        #[derive(Default)]
        struct TxFlags {
            rolled_back: AtomicBool,
            lock_called: AtomicBool,
            delete_called: AtomicBool,
            create_called: AtomicBool,
            outbox_called: AtomicBool,
        }

        struct RecordingUsers {
            inner: Arc<dyn DatabaseStore>,
            registered: User,
            flags: Arc<TxFlags>,
        }

        #[async_trait::async_trait]
        impl UserStore for RecordingUsers {
            async fn create_user(
                &self,
                email: &str,
                password_hash: &str,
            ) -> Result<User, AppError> {
                self.inner.users().create_user(email, password_hash).await
            }
            async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
                self.inner.users().get_user_by_id(id).await
            }
            async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
                if email == self.registered.email {
                    return Ok(Some(self.registered.clone()));
                }
                Ok(None)
            }
            async fn set_email_verified(
                &self,
                user_id: Uuid,
                verified: bool,
            ) -> Result<(), AppError> {
                self.inner
                    .users()
                    .set_email_verified(user_id, verified)
                    .await
            }
            async fn update_password_hash(
                &self,
                user_id: Uuid,
                new_hash: &str,
            ) -> Result<(), AppError> {
                self.inner
                    .users()
                    .update_password_hash(user_id, new_hash)
                    .await
            }
            async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
                self.inner.users().delete_user(user_id).await
            }
            async fn get_password_hash_locked(
                &self,
                _user_id: Uuid,
            ) -> Result<Option<String>, AppError> {
                self.flags.lock_called.store(true, Ordering::SeqCst);
                Ok(None)
            }
            async fn get_email_verified_locked(
                &self,
                user_id: Uuid,
            ) -> Result<Option<bool>, AppError> {
                self.inner.users().get_email_verified_locked(user_id).await
            }
        }

        struct RecordingTokens {
            flags: Arc<TxFlags>,
        }

        #[async_trait::async_trait]
        impl TokenStore for RecordingTokens {
            async fn create_verification_token(
                &self,
                _user_id: Uuid,
                _token_hash: &[u8],
                _expires_at: chrono::DateTime<Utc>,
            ) -> Result<VerificationToken, AppError> {
                Err(AppError::Internal)
            }
            async fn consume_verification_token(
                &self,
                _token_hash: &[u8],
            ) -> Result<Option<VerificationToken>, AppError> {
                Err(AppError::Internal)
            }
            async fn create_password_reset_token(
                &self,
                _user_id: Uuid,
                _token_hash: &[u8],
                _expires_at: chrono::DateTime<Utc>,
            ) -> Result<PasswordResetToken, AppError> {
                self.flags.create_called.store(true, Ordering::SeqCst);
                Err(AppError::Internal)
            }
            async fn consume_password_reset_token(
                &self,
                _token_hash: &[u8],
            ) -> Result<Option<PasswordResetToken>, AppError> {
                Err(AppError::Internal)
            }
            async fn delete_user_password_reset_tokens(
                &self,
                _user_id: Uuid,
            ) -> Result<u64, AppError> {
                self.flags.delete_called.store(true, Ordering::SeqCst);
                Ok(0)
            }
            async fn delete_verification_tokens_for_user(
                &self,
                _user_id: Uuid,
            ) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
            async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
            async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
        }

        struct RecordingOutbox {
            flags: Arc<TxFlags>,
        }

        #[async_trait::async_trait]
        impl OutboxStore for RecordingOutbox {
            async fn insert_outbox(
                &self,
                _recipient: &str,
                _email_type: &str,
                _payload: serde_json::Value,
            ) -> Result<EmailOutbox, AppError> {
                self.flags.outbox_called.store(true, Ordering::SeqCst);
                Err(AppError::Internal)
            }
            async fn claim_pending_outbox(
                &self,
                _batch_size: u32,
                _lock_duration: std::time::Duration,
            ) -> Result<Vec<EmailOutbox>, AppError> {
                Err(AppError::Internal)
            }
            async fn mark_outbox_sent(
                &self,
                _id: Uuid,
                _lease_deadline: chrono::DateTime<Utc>,
            ) -> Result<(), AppError> {
                Err(AppError::Internal)
            }
            async fn record_outbox_retry(
                &self,
                _id: Uuid,
                _lease_deadline: chrono::DateTime<Utc>,
                _retry_count: i32,
                _next_retry_at: chrono::DateTime<Utc>,
                _error_log: &str,
            ) -> Result<(), AppError> {
                Err(AppError::Internal)
            }
            async fn mark_outbox_failed(
                &self,
                _id: Uuid,
                _lease_deadline: chrono::DateTime<Utc>,
                _error_log: &str,
            ) -> Result<(), AppError> {
                Err(AppError::Internal)
            }
            async fn cleanup_sent_outbox(
                &self,
                _retention_duration: std::time::Duration,
            ) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
            async fn cleanup_failed_outbox(
                &self,
                _retention_duration: std::time::Duration,
            ) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
            async fn recover_stale_processing(
                &self,
                _stale_duration: std::time::Duration,
            ) -> Result<u64, AppError> {
                Err(AppError::Internal)
            }
        }

        struct NonTx {
            users: RecordingUsers,
            tokens: RecordingTokens,
            outbox: RecordingOutbox,
            flags: Arc<TxFlags>,
        }

        #[async_trait::async_trait]
        impl StoreTx for NonTx {
            fn users(&mut self) -> &mut dyn UserStore {
                &mut self.users
            }
            fn sessions(&mut self) -> &mut dyn SessionStore {
                unreachable!("sessions must not be accessed for non-transactional tx")
            }
            fn tokens(&mut self) -> &mut dyn TokenStore {
                &mut self.tokens
            }
            fn outbox(&mut self) -> &mut dyn OutboxStore {
                &mut self.outbox
            }
            fn oauth(&mut self) -> &mut dyn OAuthStore {
                unreachable!("oauth must not be accessed for non-transactional tx")
            }
            fn totp(&mut self) -> &mut dyn TotpStore {
                unreachable!("totp must not be accessed for non-transactional tx")
            }
            fn is_transactional(&self) -> bool {
                false
            }
            async fn lock_totp_user(&mut self, _user_id: Uuid) -> Result<(), AppError> {
                Err(AppError::Internal)
            }
            async fn now(&mut self) -> Result<chrono::DateTime<Utc>, AppError> {
                Ok(Utc::now())
            }
            async fn commit(self: Box<Self>) -> Result<(), AppError> {
                panic!("non-transactional reset tx must never commit");
            }
            async fn rollback(self: Box<Self>) -> Result<(), AppError> {
                self.flags.rolled_back.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        struct NonTxStore {
            inner: Arc<dyn DatabaseStore>,
            users: RecordingUsers,
            registered: User,
            flags: Arc<TxFlags>,
        }

        impl std::fmt::Debug for NonTxStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("NonTxStore").finish()
            }
        }

        #[async_trait::async_trait]
        impl DatabaseStore for NonTxStore {
            fn backend(&self) -> crate::config::DatabaseBackend {
                self.inner.backend()
            }
            fn users(&self) -> &dyn UserStore {
                &self.users
            }
            fn sessions(&self) -> &dyn SessionStore {
                self.inner.sessions()
            }
            fn tokens(&self) -> &dyn TokenStore {
                self.inner.tokens()
            }
            fn outbox(&self) -> &dyn OutboxStore {
                self.inner.outbox()
            }
            fn oauth(&self) -> &dyn OAuthStore {
                self.inner.oauth()
            }
            fn totp(&self) -> &dyn TotpStore {
                self.inner.totp()
            }
            fn shared_state_store(&self) -> Arc<dyn SharedStateStore> {
                self.inner.shared_state_store()
            }
            async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError> {
                Ok(Box::new(NonTx {
                    users: RecordingUsers {
                        inner: Arc::clone(&self.inner),
                        registered: self.registered.clone(),
                        flags: Arc::clone(&self.flags),
                    },
                    tokens: RecordingTokens {
                        flags: Arc::clone(&self.flags),
                    },
                    outbox: RecordingOutbox {
                        flags: Arc::clone(&self.flags),
                    },
                    flags: Arc::clone(&self.flags),
                }))
            }
            async fn ping(&self) -> Result<(), AppError> {
                self.inner.ping().await
            }
        }

        let registered_email = format!("nontx_{}@example.com", Uuid::new_v4());
        let registered = User {
            id: Uuid::new_v4(),
            email: registered_email.clone(),
            password_hash: "hash".to_string(),
            email_verified: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let flags = Arc::new(TxFlags::default());
        let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
        let inner: Arc<dyn DatabaseStore> = Arc::new(crate::db::postgres::PostgresStore::new(pool));
        let store: Arc<dyn DatabaseStore> = Arc::new(NonTxStore {
            users: RecordingUsers {
                inner: Arc::clone(&inner),
                registered: registered.clone(),
                flags: Arc::clone(&flags),
            },
            inner,
            registered,
            flags: Arc::clone(&flags),
        });
        let config = Arc::new(AppConfig {
            require_email_verification: false,
            ..Default::default()
        });
        let dispatcher = Arc::new(EmailDispatcher::new_blocking(
            None,
            std::time::Duration::from_secs(10),
        ));
        let service =
            AuthServiceImpl::new(store, config, Arc::clone(&dispatcher)).expect("test service");

        let res = service.request_password_reset(&registered_email).await;
        assert!(res.is_ok(), "non-transactional reset must neutralize error");
        assert!(flags.rolled_back.load(Ordering::SeqCst));
        assert!(!flags.lock_called.load(Ordering::SeqCst));
        assert!(!flags.delete_called.load(Ordering::SeqCst));
        assert!(!flags.create_called.load(Ordering::SeqCst));
        assert!(!flags.outbox_called.load(Ordering::SeqCst));
        assert!(dispatcher.inline_delivery_error().is_none());

        flags.rolled_back.store(false, Ordering::SeqCst);
        flags.outbox_called.store(false, Ordering::SeqCst);
        let unregistered_email = format!("nontx_missing_{}@example.com", Uuid::new_v4());
        let res = service.request_password_reset(&unregistered_email).await;
        assert!(
            res.is_ok(),
            "non-transactional unregistered reset must succeed"
        );
        assert!(flags.rolled_back.load(Ordering::SeqCst));
        assert!(!flags.outbox_called.load(Ordering::SeqCst));
    }
}
