//! Per-backend login-path proof tests.
//!
//! Fake-store tests prove service-over-trait wiring per backend config, not
//! backend SQL. Live journey tests prove real SQL only in CI service runs
//! (Postgres/MySQL/Mongo replica set); they are env-gated like the existing
//! suites and skip when their URL is unset.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
mod common;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use std::time::Duration;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use chrono::{DateTime, Utc};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use metal_auth::db::models::{
    EmailOutbox, OAuthAccount, OUTBOX_STATUS_FAILED, OUTBOX_STATUS_PENDING,
    OUTBOX_STATUS_PROCESSING, OUTBOX_STATUS_SENT, PasswordResetToken, Session as DbSession,
    TotpSecret, TotpUsedCode, TwoFactorToken, User, VerificationToken,
};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use metal_auth::{
    AppError, DatabaseBackend, DatabaseStore, OAuthStore, OutboxStore, SessionStore, StoreTx,
    TokenStore, TotpStore, UserStore,
};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use uuid::Uuid;

// ─── In-memory fake store ────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[derive(Clone, Default)]
struct FakeData {
    users: Vec<User>,
    sessions: Vec<DbSession>,
    verification_tokens: Vec<VerificationToken>,
    reset_tokens: Vec<PasswordResetToken>,
    outbox: Vec<EmailOutbox>,
    oauth_accounts: Vec<OAuthAccount>,
    totp_secrets: Vec<TotpSecret>,
    used_codes: Vec<TotpUsedCode>,
    two_factor_tokens: Vec<TwoFactorToken>,
    fail_outbox_insert: bool,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
type Shared = Arc<Mutex<FakeData>>;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn lock(shared: &Shared) -> Result<MutexGuard<'_, FakeData>, AppError> {
    shared.lock().map_err(|_| AppError::Internal)
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn normalize(email: &str) -> String {
    email.trim().to_lowercase()
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeUsers(Shared);
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeSessions(Shared);
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeTokens(Shared);
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeOutbox(Shared);
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeOAuth(Shared);
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeTotp(Shared);

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct SubStores {
    users: FakeUsers,
    sessions: FakeSessions,
    tokens: FakeTokens,
    outbox: FakeOutbox,
    oauth: FakeOAuth,
    totp: FakeTotp,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn substores(shared: &Shared) -> SubStores {
    SubStores {
        users: FakeUsers(Arc::clone(shared)),
        sessions: FakeSessions(Arc::clone(shared)),
        tokens: FakeTokens(Arc::clone(shared)),
        outbox: FakeOutbox(Arc::clone(shared)),
        oauth: FakeOAuth(Arc::clone(shared)),
        totp: FakeTotp(Arc::clone(shared)),
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub struct FakeStore {
    backend: DatabaseBackend,
    transactional: bool,
    root: Shared,
    subs: SubStores,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
impl std::fmt::Debug for FakeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeStore")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
impl FakeStore {
    fn new(backend: DatabaseBackend) -> Self {
        Self::with_transactional(backend, true)
    }

    fn new_non_transactional(backend: DatabaseBackend) -> Self {
        Self::with_transactional(backend, false)
    }

    fn with_transactional(backend: DatabaseBackend, transactional: bool) -> Self {
        let root: Shared = Arc::new(Mutex::new(FakeData::default()));
        Self {
            backend,
            transactional,
            subs: substores(&root),
            root,
        }
    }

    fn verification_token_for(&self, email: &str) -> Option<String> {
        let data = self.root.lock().ok()?;
        data.outbox
            .iter()
            .rev()
            .find(|row| row.recipient == email)
            .and_then(|row| row.payload.get("token").and_then(|t| t.as_str()))
            .map(str::to_string)
    }

    fn fail_outbox_inserts(&self) {
        lock(&self.root)
            .expect("fake store lock")
            .fail_outbox_insert = true;
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
struct FakeTx {
    root: Shared,
    snap: Shared,
    subs: SubStores,
    transactional: bool,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl DatabaseStore for FakeStore {
    fn backend(&self) -> DatabaseBackend {
        self.backend
    }
    fn users(&self) -> &dyn UserStore {
        &self.subs.users
    }
    fn sessions(&self) -> &dyn SessionStore {
        &self.subs.sessions
    }
    fn tokens(&self) -> &dyn TokenStore {
        &self.subs.tokens
    }
    fn outbox(&self) -> &dyn OutboxStore {
        &self.subs.outbox
    }
    fn oauth(&self) -> &dyn OAuthStore {
        &self.subs.oauth
    }
    fn totp(&self) -> &dyn TotpStore {
        &self.subs.totp
    }
    async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError> {
        if self.transactional {
            let snapshot = lock(&self.root)?.clone();
            let snap: Shared = Arc::new(Mutex::new(snapshot));
            Ok(Box::new(FakeTx {
                root: Arc::clone(&self.root),
                subs: substores(&snap),
                snap,
                transactional: true,
            }))
        } else {
            let shared = Arc::clone(&self.root);
            Ok(Box::new(FakeTx {
                root: Arc::clone(&self.root),
                subs: substores(&shared),
                snap: shared,
                transactional: false,
            }))
        }
    }
    async fn ping(&self) -> Result<(), AppError> {
        Ok(())
    }
    fn shared_state_store(&self) -> Arc<dyn metal_auth::SharedStateStore> {
        Arc::new(metal_auth::db::InMemorySharedStateStore::new())
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl StoreTx for FakeTx {
    fn users(&mut self) -> &mut dyn UserStore {
        &mut self.subs.users
    }
    fn sessions(&mut self) -> &mut dyn SessionStore {
        &mut self.subs.sessions
    }
    fn tokens(&mut self) -> &mut dyn TokenStore {
        &mut self.subs.tokens
    }
    fn outbox(&mut self) -> &mut dyn OutboxStore {
        &mut self.subs.outbox
    }
    fn oauth(&mut self) -> &mut dyn OAuthStore {
        &mut self.subs.oauth
    }
    fn totp(&mut self) -> &mut dyn TotpStore {
        &mut self.subs.totp
    }
    fn is_transactional(&self) -> bool {
        self.transactional
    }
    async fn lock_totp_user(&mut self, _user_id: Uuid) -> Result<(), AppError> {
        Ok(())
    }
    async fn now(&mut self) -> Result<DateTime<Utc>, AppError> {
        Ok(Utc::now())
    }
    async fn commit(self: Box<Self>) -> Result<(), AppError> {
        if self.transactional {
            let snapshot = lock(&self.snap)?.clone();
            *lock(&self.root)? = snapshot;
        }
        Ok(())
    }
    async fn rollback(self: Box<Self>) -> Result<(), AppError> {
        Ok(())
    }
}

// ─── UserStore ───────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl UserStore for FakeUsers {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError> {
        let email = normalize(email);
        let mut data = lock(&self.0)?;
        if data.users.iter().any(|u| u.email == email) {
            return Err(AppError::EmailAlreadyExists);
        }
        let now = Utc::now();
        let user = User {
            id: Uuid::new_v4(),
            email,
            password_hash: password_hash.to_string(),
            email_verified: false,
            created_at: now,
            updated_at: now,
        };
        data.users.push(user.clone());
        Ok(user)
    }
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
        Ok(lock(&self.0)?.users.iter().find(|u| u.id == id).cloned())
    }
    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        let email = normalize(email);
        Ok(lock(&self.0)?
            .users
            .iter()
            .find(|u| u.email == email)
            .cloned())
    }
    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(user) = data.users.iter_mut().find(|u| u.id == user_id) {
            user.email_verified = verified;
            user.updated_at = Utc::now();
        }
        Ok(())
    }
    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(user) = data.users.iter_mut().find(|u| u.id == user_id) {
            user.password_hash = new_hash.to_string();
            user.updated_at = Utc::now();
        }
        Ok(())
    }
    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.users.len();
        data.users.retain(|u| u.id != user_id);
        data.sessions.retain(|s| s.user_id != user_id);
        data.verification_tokens.retain(|t| t.user_id != user_id);
        data.reset_tokens.retain(|t| t.user_id != user_id);
        data.oauth_accounts.retain(|a| a.user_id != user_id);
        data.totp_secrets.retain(|s| s.user_id != user_id);
        data.used_codes.retain(|c| c.user_id != user_id);
        data.two_factor_tokens.retain(|t| t.user_id != user_id);
        Ok(data.users.len() < before)
    }
    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError> {
        Ok(lock(&self.0)?
            .users
            .iter()
            .find(|u| u.id == user_id)
            .map(|u| u.password_hash.clone()))
    }
    async fn get_email_verified_locked(&self, user_id: Uuid) -> Result<Option<bool>, AppError> {
        Ok(lock(&self.0)?
            .users
            .iter()
            .find(|u| u.id == user_id)
            .map(|u| u.email_verified))
    }
}

// ─── SessionStore ────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl SessionStore for FakeSessions {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<DbSession, AppError> {
        let now = Utc::now();
        let session = DbSession {
            id: Uuid::new_v4(),
            user_id,
            token_hash: token_hash.to_string(),
            created_at: now,
            last_active_at: now,
            absolute_expires_at,
            session_type: session_type.to_string(),
            csrf_token: csrf_token.map(str::to_string),
        };
        lock(&self.0)?.sessions.push(session.clone());
        Ok(session)
    }
    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<DbSession>, AppError> {
        Ok(lock(&self.0)?
            .sessions
            .iter()
            .find(|s| s.token_hash == token_hash)
            .cloned())
    }
    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(s) = data.sessions.iter_mut().find(|s| s.id == session_id) {
            s.last_active_at = last_active_at;
        }
        Ok(())
    }
    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(s) = data.sessions.iter_mut().find(|s| s.id == session_id) {
            s.token_hash = new_token_hash.to_string();
            s.csrf_token = new_csrf_token.map(str::to_string);
            s.last_active_at = last_active_at;
        }
        Ok(())
    }
    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError> {
        lock(&self.0)?.sessions.retain(|s| s.id != session_id);
        Ok(())
    }
    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.sessions.len();
        data.sessions.retain(|s| s.token_hash != token_hash);
        Ok(data.sessions.len() < before)
    }
    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.sessions.len();
        data.sessions.retain(|s| s.user_id != user_id);
        Ok((before - data.sessions.len()) as u64)
    }
    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<DbSession>, AppError> {
        let mut rows: Vec<DbSession> = lock(&self.0)?
            .sessions
            .iter()
            .filter(|s| s.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.last_active_at));
        Ok(rows)
    }
    async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
        let now = Utc::now();
        let mut data = lock(&self.0)?;
        let before = data.sessions.len();
        data.sessions.retain(|s| s.absolute_expires_at > now);
        Ok((before - data.sessions.len()) as u64)
    }
    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<DbSession>, AppError> {
        Ok(lock(&self.0)?
            .sessions
            .iter()
            .find(|s| s.token_hash == token_hash && s.user_id == user_id)
            .cloned())
    }
}

// ─── TokenStore ──────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl TokenStore for FakeTokens {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError> {
        let token = VerificationToken {
            token_hash: token_hash.to_vec(),
            user_id,
            expires_at,
            created_at: Utc::now(),
        };
        lock(&self.0)?.verification_tokens.push(token.clone());
        Ok(token)
    }
    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(pos) = data
            .verification_tokens
            .iter()
            .position(|t| t.token_hash == token_hash)
        {
            return Ok(Some(data.verification_tokens.remove(pos)));
        }
        Ok(None)
    }
    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError> {
        let token = PasswordResetToken {
            token_hash: token_hash.to_vec(),
            user_id,
            expires_at,
            created_at: Utc::now(),
        };
        lock(&self.0)?.reset_tokens.push(token.clone());
        Ok(token)
    }
    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(pos) = data
            .reset_tokens
            .iter()
            .position(|t| t.token_hash == token_hash)
        {
            return Ok(Some(data.reset_tokens.remove(pos)));
        }
        Ok(None)
    }
    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.reset_tokens.len();
        data.reset_tokens.retain(|t| t.user_id != user_id);
        Ok((before - data.reset_tokens.len()) as u64)
    }
    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.verification_tokens.len();
        data.verification_tokens.retain(|t| t.user_id != user_id);
        Ok((before - data.verification_tokens.len()) as u64)
    }
    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
        let now = Utc::now();
        let mut data = lock(&self.0)?;
        let before = data.verification_tokens.len();
        data.verification_tokens.retain(|t| t.expires_at > now);
        Ok((before - data.verification_tokens.len()) as u64)
    }
    async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
        let now = Utc::now();
        let mut data = lock(&self.0)?;
        let before = data.reset_tokens.len();
        data.reset_tokens.retain(|t| t.expires_at > now);
        Ok((before - data.reset_tokens.len()) as u64)
    }
}

// ─── OutboxStore ─────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl OutboxStore for FakeOutbox {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError> {
        let now = Utc::now();
        let row = EmailOutbox {
            id: Uuid::new_v4(),
            recipient: recipient.to_string(),
            email_type: email_type.to_string(),
            payload,
            status: OUTBOX_STATUS_PENDING.to_string(),
            retry_count: 0,
            next_retry_at: now,
            created_at: now,
            sent_at: None,
            failed_at: None,
            error_log: None,
        };
        let mut data = lock(&self.0)?;
        if data.fail_outbox_insert {
            return Err(AppError::Internal);
        }
        data.outbox.push(row.clone());
        Ok(row)
    }
    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError> {
        let now = Utc::now();
        let lease_until = now + chrono::Duration::from_std(lock_duration).unwrap_or_default();
        let mut data = lock(&self.0)?;
        let mut claimed: Vec<EmailOutbox> = Vec::new();
        let mut idx: Vec<usize> = data
            .outbox
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                (r.status == OUTBOX_STATUS_PENDING || r.status == OUTBOX_STATUS_PROCESSING)
                    && r.next_retry_at <= now
            })
            .map(|(i, _)| i)
            .collect();
        idx.sort_by_key(|&i| data.outbox[i].next_retry_at);
        for i in idx.into_iter().take(batch_size as usize) {
            data.outbox[i].status = OUTBOX_STATUS_PROCESSING.to_string();
            data.outbox[i].next_retry_at = lease_until;
            claimed.push(data.outbox[i].clone());
        }
        Ok(claimed)
    }
    async fn mark_outbox_sent(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(row) = data.outbox.iter_mut().find(|r| r.id == id)
            && row.status == OUTBOX_STATUS_PROCESSING
            && row.next_retry_at == lease_deadline
        {
            row.status = OUTBOX_STATUS_SENT.to_string();
            row.sent_at = Some(Utc::now());
            row.error_log = None;
        }
        Ok(())
    }
    async fn record_outbox_retry(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(row) = data.outbox.iter_mut().find(|r| r.id == id)
            && row.status == OUTBOX_STATUS_PROCESSING
            && row.next_retry_at == lease_deadline
        {
            row.status = OUTBOX_STATUS_PENDING.to_string();
            row.retry_count = retry_count;
            row.next_retry_at = next_retry_at;
            row.error_log = Some(error_log.to_string());
        }
        Ok(())
    }
    async fn mark_outbox_failed(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        if let Some(row) = data.outbox.iter_mut().find(|r| r.id == id)
            && row.status == OUTBOX_STATUS_PROCESSING
            && row.next_retry_at == lease_deadline
        {
            row.status = OUTBOX_STATUS_FAILED.to_string();
            row.failed_at = Some(Utc::now());
            row.error_log = Some(error_log.to_string());
        }
        Ok(())
    }
    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(retention_duration).unwrap_or(chrono::Duration::days(7));
        let mut data = lock(&self.0)?;
        let before = data.outbox.len();
        data.outbox
            .retain(|r| !(r.status == OUTBOX_STATUS_SENT && r.sent_at.is_some_and(|t| t < cutoff)));
        Ok((before - data.outbox.len()) as u64)
    }
    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(retention_duration).unwrap_or(chrono::Duration::days(7));
        let mut data = lock(&self.0)?;
        let before = data.outbox.len();
        data.outbox
            .retain(|r| !(r.status == OUTBOX_STATUS_FAILED && r.created_at < cutoff));
        Ok((before - data.outbox.len()) as u64)
    }
    async fn recover_stale_processing(&self, _stale_duration: Duration) -> Result<u64, AppError> {
        let now = Utc::now();
        let mut data = lock(&self.0)?;
        let mut count = 0u64;
        for row in data.outbox.iter_mut() {
            if row.status == OUTBOX_STATUS_PROCESSING && row.next_retry_at <= now {
                row.status = OUTBOX_STATUS_PENDING.to_string();
                count += 1;
            }
        }
        Ok(count)
    }
}

// ─── OAuthStore ──────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl OAuthStore for FakeOAuth {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError> {
        Ok(lock(&self.0)?
            .oauth_accounts
            .iter()
            .find(|a| a.provider_id == provider_id && a.provider_user_id == provider_user_id)
            .cloned())
    }
    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        let mut rows: Vec<OAuthAccount> = lock(&self.0)?
            .oauth_accounts
            .iter()
            .filter(|a| a.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by_key(|a| a.created_at);
        Ok(rows)
    }
    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError> {
        let mut data = lock(&self.0)?;
        if data
            .oauth_accounts
            .iter()
            .any(|a| a.provider_id == provider_id && a.provider_user_id == provider_user_id)
        {
            return Err(AppError::OAuthAccountLinkConflict);
        }
        let now = Utc::now();
        let account = OAuthAccount {
            id: Uuid::new_v4(),
            user_id,
            provider_id: provider_id.to_string(),
            provider_user_id: provider_user_id.to_string(),
            email: normalize(email),
            created_at: now,
            updated_at: now,
        };
        data.oauth_accounts.push(account.clone());
        Ok(account)
    }
    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.oauth_accounts.len();
        data.oauth_accounts
            .retain(|a| !(a.user_id == user_id && a.provider_id == provider_id));
        Ok(data.oauth_accounts.len() < before)
    }
}

// ─── TotpStore ───────────────────────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl TotpStore for FakeTotp {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError> {
        Ok(lock(&self.0)?
            .totp_secrets
            .iter()
            .find(|s| s.user_id == user_id)
            .cloned())
    }
    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError> {
        let mut data = lock(&self.0)?;
        if !data.users.iter().any(|u| u.id == user_id) {
            return Err(AppError::NotFound);
        }
        if let Some(existing) = data.totp_secrets.iter_mut().find(|s| s.user_id == user_id) {
            if existing.enabled {
                return Err(AppError::TotpAlreadyEnabled);
            }
            existing.encrypted_secret = encrypted_secret.to_vec();
            existing.backup_codes = backup_codes;
            existing.updated_at = Utc::now();
            return Ok(existing.clone());
        }
        let now = Utc::now();
        let secret = TotpSecret {
            id: Uuid::new_v4(),
            user_id,
            encrypted_secret: encrypted_secret.to_vec(),
            backup_codes,
            enabled: false,
            created_at: now,
            updated_at: now,
        };
        data.totp_secrets.push(secret.clone());
        Ok(secret)
    }
    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(s) = data
            .totp_secrets
            .iter_mut()
            .find(|s| s.user_id == user_id && !s.enabled)
        {
            s.enabled = true;
            s.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }
    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(s) = data
            .totp_secrets
            .iter_mut()
            .find(|s| s.user_id == user_id && s.enabled)
        {
            s.enabled = false;
            s.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }
    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        if data
            .used_codes
            .iter()
            .any(|c| c.user_id == user_id && c.code_hash == code_hash)
        {
            return Err(AppError::TotpCodeReplayed);
        }
        data.used_codes.push(TotpUsedCode {
            id: Uuid::new_v4(),
            user_id,
            code_hash: code_hash.to_vec(),
            used_at: Utc::now(),
        });
        Ok(true)
    }
    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        Ok(lock(&self.0)?
            .used_codes
            .iter()
            .any(|c| c.user_id == user_id && c.code_hash == code_hash))
    }
    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError> {
        let token = TwoFactorToken {
            id: Uuid::new_v4(),
            user_id,
            token_hash: token_hash.to_vec(),
            credential_hash: Some(credential_hash.to_string()),
            expires_at,
        };
        lock(&self.0)?.two_factor_tokens.push(token.clone());
        Ok(token)
    }
    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(pos) = data
            .two_factor_tokens
            .iter()
            .position(|t| t.token_hash == token_hash)
        {
            return Ok(Some(data.two_factor_tokens.remove(pos)));
        }
        Ok(None)
    }
    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut data = lock(&self.0)?;
        let before = data.two_factor_tokens.len();
        data.two_factor_tokens.retain(|t| t.user_id != user_id);
        Ok((before - data.two_factor_tokens.len()) as u64)
    }
    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
        let now = Utc::now();
        let mut data = lock(&self.0)?;
        let before = data.two_factor_tokens.len();
        data.two_factor_tokens.retain(|t| t.expires_at > now);
        Ok((before - data.two_factor_tokens.len()) as u64)
    }
    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(max_age).unwrap_or(chrono::Duration::minutes(10));
        let mut data = lock(&self.0)?;
        let before = data.used_codes.len();
        data.used_codes.retain(|c| c.used_at > cutoff);
        Ok((before - data.used_codes.len()) as u64)
    }
    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError> {
        Ok(lock(&self.0)?
            .totp_secrets
            .iter()
            .find(|s| s.user_id == user_id)
            .is_some_and(|s| s.enabled))
    }
    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        if let Some(s) = data
            .totp_secrets
            .iter_mut()
            .find(|s| s.user_id == user_id && s.encrypted_secret == encrypted_secret && !s.enabled)
        {
            s.enabled = true;
            s.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }
    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        let Some(secret) = data.totp_secrets.iter_mut().find(|s| s.user_id == user_id) else {
            return Ok(false);
        };
        let Some(arr) = secret.backup_codes.as_array_mut() else {
            return Ok(false);
        };
        if let Some(pos) = arr.iter().position(|v| v.as_str() == Some(matched_hash)) {
            arr.remove(pos);
            secret.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }
    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError> {
        let mut data = lock(&self.0)?;
        data.totp_secrets.retain(|s| s.user_id != user_id);
        data.used_codes.retain(|c| c.user_id != user_id);
        Ok(())
    }
    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        let mut data = lock(&self.0)?;
        data.used_codes
            .retain(|c| !(c.user_id == user_id && c.used_at < prune_cutoff));
        if Utc::now() >= window_end {
            return Ok(false);
        }
        if data
            .used_codes
            .iter()
            .any(|c| c.user_id == user_id && c.code_hash == code_hash)
        {
            return Err(AppError::TotpCodeReplayed);
        }
        data.used_codes.push(TotpUsedCode {
            id: Uuid::new_v4(),
            user_id,
            code_hash: code_hash.to_vec(),
            used_at,
        });
        Ok(true)
    }
    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        Ok(lock(&self.0)?
            .two_factor_tokens
            .iter()
            .find(|t| t.token_hash == token_hash)
            .cloned())
    }
}

// ─── Fake-store login-path suite ─────────────────────────────────────────────

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn fake_config(backend: DatabaseBackend) -> metal_auth::Config {
    let (database_url, mongo) = match backend {
        DatabaseBackend::Postgres => ("postgres://localhost/metal_auth_fake", None),
        DatabaseBackend::Mysql => ("mysql://localhost/metal_auth_fake", None),
        DatabaseBackend::Mongodb => (
            "mongodb://localhost/metal_auth_fake",
            Some(metal_auth::MongoConfig {
                database_name: "metal_auth_fake".into(),
                allow_non_transactional_standalone: false,
            }),
        ),
    };
    metal_auth::Config {
        database_url: database_url.into(),
        backend,
        mongo,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: 5,
        min_connections: 1,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: Duration::from_secs(1),
        outbox_max_backoff: Duration::from_secs(300),
        outbox_sent_retention: Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        rate_limit: metal_auth::RateLimitConfig::default(),
        oauth: metal_auth::OAuthConfig {
            state_secret: "01234567890123456789012345678901".into(),
            ..metal_auth::OAuthConfig::default()
        },
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: metal_auth::AppConfig {
            // No sender in this fixture; the fake suite verifies email explicitly.
            require_email_verification: false,
            ..common::test_auth_config()
        },
        trust_proxy_hops: 0,
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[derive(Debug)]
struct MockProvider {
    user_info: metal_auth::UserInfo,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[async_trait::async_trait]
impl metal_auth::OAuthProvider for MockProvider {
    fn id(&self) -> &'static str {
        "google"
    }
    fn auth_url(&self, state: &str, code_challenge: &str) -> String {
        format!("https://mock.provider/auth?state={state}&code_challenge={code_challenge}")
    }
    async fn exchange_code(
        &self,
        code: &str,
        _code_verifier: &str,
    ) -> Result<metal_auth::TokenResponse, AppError> {
        if code == "bad_code" {
            return Err(AppError::OAuthProviderError);
        }
        Ok(metal_auth::TokenResponse {
            access_token: "mock_access_token".into(),
            token_type: "Bearer".into(),
            refresh_token: None,
            expires_in: Some(3600),
            id_token: None,
            raw: std::collections::HashMap::new(),
        })
    }
    async fn fetch_user_info(
        &self,
        _tokens: &metal_auth::TokenResponse,
    ) -> Result<metal_auth::UserInfo, AppError> {
        Ok(self.user_info.clone())
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
async fn run_fake_suite(backend: DatabaseBackend) {
    let fake = Arc::new(FakeStore::new(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let state = metal_auth::AppState::new_with_store(store, fake_config(backend))
        .expect("fake AppState builds");
    assert_eq!(state.store().backend(), backend);

    let email = format!("fake_{}@example.com", Uuid::new_v4());
    let password = common::dynamic_password();

    state
        .auth_service
        .signup(&email, &password)
        .await
        .expect("signup");
    let token = fake
        .verification_token_for(&email)
        .expect("signup writes verification token to outbox");
    state
        .auth_service
        .verify_email(&token)
        .await
        .expect("verify email");

    let proof = state
        .auth_service
        .login_with_proof(&email, &password)
        .await
        .expect("login_with_proof");
    let user_id = proof.user_id;
    let (_session, raw) = state
        .session_service
        .create_session_checked(user_id, &proof.credential_hash, "bearer", None, None)
        .await
        .expect("fresh credential mints session");
    state
        .session_service
        .get_session(&raw)
        .await
        .expect("minted session validates");

    // Logout must work on every backend: revocation is store-only and must not
    // build a default (Postgres) config on a mysql/mongodb build.
    state
        .auth_service
        .logout(&raw)
        .await
        .expect("logout revokes the minted session");
    assert!(
        matches!(
            state.session_service.get_session(&raw).await,
            Err(AppError::SessionNotFound)
        ),
        "a logged-out session must no longer validate"
    );
    state
        .auth_service
        .logout(&raw)
        .await
        .expect("a second logout is idempotent");

    let wrong_password = format!("{password}X");
    let wrong = state
        .auth_service
        .login_with_proof(&email, &wrong_password)
        .await;
    assert!(
        matches!(wrong, Err(AppError::InvalidCredentials)),
        "wrong password: {wrong:?}"
    );
    let unknown_email = format!("missing_{}@example.com", Uuid::new_v4());
    let unknown = state
        .auth_service
        .login_with_proof(&unknown_email, &password)
        .await;
    assert!(
        matches!(unknown, Err(AppError::InvalidCredentials)),
        "unknown email: {unknown:?}"
    );

    // Stale credential: password changed after the proof was issued.
    let proof2 = state
        .auth_service
        .login_with_proof(&email, &password)
        .await
        .expect("second login_with_proof");
    state
        .store()
        .users()
        .update_password_hash(user_id, "$argon2id$stale$changedhash")
        .await
        .expect("rotate password hash");
    let stale = state
        .session_service
        .create_session_checked(user_id, &proof2.credential_hash, "bearer", None, None)
        .await;
    assert!(
        matches!(stale, Err(AppError::SessionInvalid)),
        "stale credential must be rejected: {stale:?}"
    );

    // OAuth convergence: same identity + verified email links to the existing
    // user, and a second callback converges on that same user.
    let mut providers: std::collections::HashMap<String, Arc<dyn metal_auth::OAuthProvider>> =
        std::collections::HashMap::new();
    providers.insert(
        "google".into(),
        Arc::new(MockProvider {
            user_info: metal_auth::UserInfo {
                provider_id: "google".into(),
                provider_user_id: format!("goog_{backend}_{user_id}"),
                email: Some(email.clone()),
                email_verified: true,
                name: None,
                avatar_url: None,
            },
        }),
    );
    let oauth = metal_auth::OAuthService::with_providers(
        Arc::clone(state.store()),
        Arc::new(state.config.clone()),
        Arc::clone(&state.session_service),
        Arc::clone(&state.totp_service),
        providers,
        state.store().shared_state_store(),
    );
    for _ in 0..2 {
        let (auth_url, set_cookie) = oauth
            .get_authorization_url("google", None)
            .expect("oauth authorize url");
        let state_token = auth_url
            .split("state=")
            .nth(1)
            .expect("state in url")
            .split('&')
            .next()
            .expect("state token");
        let outcome = oauth
            .handle_callback_extended(
                "google",
                "code123",
                state_token,
                Some(&set_cookie),
                "bearer",
                None,
                None,
            )
            .await
            .expect("oauth callback");
        match outcome {
            metal_auth::OAuthCallbackOutcome::Login(result) => {
                assert_eq!(result.user.id, user_id, "oauth converges on existing user");
            }
            other => panic!("expected oauth Login outcome, got {other:?}"),
        }
    }

    // TOTP enroll -> confirm -> verify, then replay of the same code.
    let enrollment = state
        .totp_service
        .enroll_totp(user_id)
        .await
        .expect("totp enroll");
    let confirm_code = common::code_at(
        &enrollment.secret_base32,
        metal_auth::totp::crypto::current_totp_counter(),
    );
    state
        .totp_service
        .confirm_enrollment(user_id, &confirm_code, "127.0.0.1")
        .await
        .expect("totp confirm");
    let code = common::next_totp_code(&enrollment.secret_base32);
    state
        .totp_service
        .verify_totp(user_id, &code, "127.0.0.1")
        .await
        .expect("totp verify");
    let replay = state
        .totp_service
        .verify_totp(user_id, &code, "127.0.0.1")
        .await;
    assert!(
        matches!(replay, Err(AppError::TotpCodeReplayed)),
        "totp replay must be rejected: {replay:?}"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn fake_postgres_login_path() {
    run_fake_suite(DatabaseBackend::Postgres).await;
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn fake_mysql_login_path() {
    run_fake_suite(DatabaseBackend::Mysql).await;
}

#[cfg(feature = "mongodb")]
#[tokio::test]
async fn fake_mongodb_login_path() {
    run_fake_suite(DatabaseBackend::Mongodb).await;
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn active_fake_backend() -> DatabaseBackend {
    #[cfg(feature = "postgres")]
    {
        DatabaseBackend::Postgres
    }
    #[cfg(all(not(feature = "postgres"), feature = "mysql"))]
    {
        DatabaseBackend::Mysql
    }
    #[cfg(all(not(feature = "postgres"), not(feature = "mysql"), feature = "mongodb"))]
    {
        DatabaseBackend::Mongodb
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn registered_resend_storage_failure_is_neutral() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let sender = Arc::new(metal_auth::email::test_utils::CapturingEmailSender::new());
    let dispatcher = Arc::new(metal_auth::EmailDispatcher::new_blocking(
        Some(Arc::clone(&sender) as metal_auth::SharedEmailSender),
        Duration::from_secs(1),
    ));
    let state = metal_auth::AppState::with_configs_dispatcher_and_store(
        fake_config(backend),
        Some(dispatcher),
        store.clone(),
    )
    .expect("fake AppState builds");
    let email = format!("registered_{}@example.com", Uuid::new_v4());
    store
        .users()
        .create_user(&email, "$argon2id$unused")
        .await
        .expect("seed user");
    fake.fail_outbox_inserts();

    let result = state.auth_service.resend_verification(&email).await;
    assert!(
        result.is_ok(),
        "registered resend storage failure must stay neutral"
    );
    assert!(
        sender.verification_calls().is_empty(),
        "failed resend must not dispatch mail"
    );
    let data = lock(&fake.root).expect("lock fake store");
    assert_eq!(
        data.outbox.len(),
        0,
        "failed resend must leave no outbox row"
    );
    assert_eq!(
        data.verification_tokens.len(),
        0,
        "failed resend must leave no verification token"
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn unregistered_resend_skips_outbox_without_rollback() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new_non_transactional(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let state = metal_auth::AppState::new_with_store(store, fake_config(backend))
        .expect("fake AppState builds");
    let email = format!("ghost_{}@example.com", Uuid::new_v4());

    for _ in 0..2 {
        state
            .auth_service
            .resend_verification(&email)
            .await
            .expect("unregistered resend stays neutral");
    }

    let data = lock(&fake.root).expect("lock fake store");
    assert_eq!(
        data.outbox.len(),
        0,
        "non-transactional dummy work must not persist an outbox row"
    );
    assert_eq!(
        data.verification_tokens.len(),
        0,
        "non-transactional dummy work must persist no token rows"
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn registered_resend_fails_closed_without_transactions() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new_non_transactional(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let sender = Arc::new(metal_auth::email::test_utils::CapturingEmailSender::new());
    let dispatcher = Arc::new(metal_auth::EmailDispatcher::new_blocking(
        Some(Arc::clone(&sender) as metal_auth::SharedEmailSender),
        Duration::from_secs(1),
    ));
    let state = metal_auth::AppState::with_configs_dispatcher_and_store(
        fake_config(backend),
        Some(dispatcher),
        store.clone(),
    )
    .expect("fake AppState builds");
    let email = format!("registered_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "$argon2id$unused")
        .await
        .expect("seed user");
    let (_, existing_hash) = metal_auth::crypto::generate_token();
    store
        .tokens()
        .create_verification_token(
            user.id,
            &existing_hash,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("seed verification token");

    let result = state.auth_service.resend_verification(&email).await;
    assert!(
        result.is_ok(),
        "non-transactional registered resend must stay neutral"
    );
    assert!(
        sender.verification_calls().is_empty(),
        "failed resend must not dispatch mail"
    );
    let data = lock(&fake.root).expect("lock fake store");
    assert_eq!(
        data.outbox.len(),
        0,
        "failed resend must leave no outbox row"
    );
    assert_eq!(
        data.verification_tokens.len(),
        1,
        "failed resend must not add a replacement token"
    );
    assert_eq!(
        data.verification_tokens[0].token_hash, existing_hash,
        "failed resend must keep the pre-existing verification token"
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn verify_email_fails_closed_without_transactions() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new_non_transactional(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let state = metal_auth::AppState::new_with_store(store.clone(), fake_config(backend))
        .expect("fake AppState builds");
    let email = format!("verify_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "$argon2id$unused")
        .await
        .expect("seed user");
    store
        .oauth()
        .link_account(user.id, "facebook", "fb-verify-sub", &email)
        .await
        .expect("seed oauth link");
    store
        .sessions()
        .create_session(
            user.id,
            "session-hash",
            "cookie",
            None,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("seed session");
    let (raw_token, token_hash) = metal_auth::crypto::generate_token();
    store
        .tokens()
        .create_verification_token(
            user.id,
            &token_hash,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("seed verification token");

    let result = state.auth_service.verify_email(&raw_token).await;
    assert!(
        matches!(result, Err(AppError::TransactionNotSupported)),
        "non-transactional verify must fail closed"
    );
    let data = lock(&fake.root).expect("lock fake store");
    let stored_user = data
        .users
        .iter()
        .find(|candidate| candidate.id == user.id)
        .expect("seeded user");
    assert!(
        !stored_user.email_verified,
        "failed verify must not mark the email verified"
    );
    assert_eq!(
        data.verification_tokens.len(),
        1,
        "failed verify must leave the token usable"
    );
    assert_eq!(
        data.oauth_accounts.len(),
        1,
        "failed verify must keep the oauth link intact"
    );
    assert_eq!(
        data.sessions.len(),
        1,
        "failed verify must not revoke sessions"
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn reset_password_fails_closed_without_transactions() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new_non_transactional(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let state = metal_auth::AppState::new_with_store(store.clone(), fake_config(backend))
        .expect("fake AppState builds");
    let email = format!("reset_{}@example.com", Uuid::new_v4());
    let old_hash = "$argon2id$old$sentinel";
    let user = store
        .users()
        .create_user(&email, old_hash)
        .await
        .expect("seed user");
    store
        .oauth()
        .link_account(user.id, "facebook", "fb-reset-sub", &email)
        .await
        .expect("seed oauth link");
    store
        .sessions()
        .create_session(
            user.id,
            "session-hash",
            "cookie",
            None,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("seed session");
    let (raw_token, token_hash) = metal_auth::crypto::generate_token();
    store
        .tokens()
        .create_password_reset_token(
            user.id,
            &token_hash,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("seed reset token");

    let result = state
        .auth_service
        .reset_password(&raw_token, &common::dynamic_password())
        .await;
    assert!(
        matches!(result, Err(AppError::TransactionNotSupported)),
        "non-transactional reset must fail closed"
    );
    let data = lock(&fake.root).expect("lock fake store");
    let stored_user = data
        .users
        .iter()
        .find(|candidate| candidate.id == user.id)
        .expect("seeded user");
    assert_eq!(
        stored_user.password_hash, old_hash,
        "failed reset must not change the password"
    );
    assert!(
        !stored_user.email_verified,
        "failed reset must not mark the email verified"
    );
    assert_eq!(
        data.oauth_accounts.len(),
        1,
        "failed reset must keep the oauth link intact"
    );
    assert_eq!(
        data.sessions.len(),
        1,
        "failed reset must not revoke sessions"
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
#[tokio::test]
async fn stale_hash_login_fails_closed_without_transactions() {
    let backend = active_fake_backend();
    let fake = Arc::new(FakeStore::new_non_transactional(backend));
    let store: Arc<dyn DatabaseStore> = fake.clone();
    let state = metal_auth::AppState::new_with_store(store.clone(), fake_config(backend))
        .expect("fake AppState builds");
    let email = format!("rehash_{}@example.com", Uuid::new_v4());
    let password = common::dynamic_password();
    let old_config = metal_auth::AppConfig {
        argon2_m_cost: 8192,
        argon2_t_cost: 1,
        argon2_p_cost: 1,
        ..Default::default()
    };
    let old_hash =
        metal_auth::crypto::hash_password(&password, &old_config).expect("hash old password");
    let user = store
        .users()
        .create_user(&email, &old_hash)
        .await
        .expect("seed user");
    store
        .users()
        .set_email_verified(user.id, true)
        .await
        .expect("mark user verified");

    let result = state.auth_service.login_with_proof(&email, &password).await;
    assert!(
        matches!(result, Err(AppError::TransactionNotSupported)),
        "non-transactional rehash must fail closed"
    );
    let data = lock(&fake.root).expect("lock fake store");
    let stored = data
        .users
        .iter()
        .find(|candidate| candidate.id == user.id)
        .expect("seeded user");
    assert_eq!(
        stored.password_hash, old_hash,
        "failed rehash must preserve the stored hash"
    );
}

// ─── Live journeys (CI services only; env-gated like existing suites) ───────

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
async fn live_bearer_journey(app: &common::TestApp) {
    use axum::http::{HeaderMap, Method, StatusCode, header};

    let (email, password) = common::create_verified_user(app).await;

    let unauthenticated = app
        .dispatch(common::empty_request(Method::GET, "/auth/session"))
        .await;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let mut login_headers = HeaderMap::new();
    login_headers.insert(
        "x-auth-type",
        "bearer".parse().expect("valid x-auth-type header"),
    );
    let login_resp = app
        .dispatch(common::json_request_with_headers(
            Method::POST,
            "/auth/login",
            serde_json::json!({ "email": email, "password": password }),
            login_headers,
        ))
        .await;
    assert_eq!(
        login_resp.status(),
        StatusCode::OK,
        "{}",
        login_resp.body_str
    );
    let token = login_resp.json["token"]
        .as_str()
        .expect("bearer login returns token")
        .to_string();

    let mut bearer_headers = HeaderMap::new();
    bearer_headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("valid bearer header"),
    );
    let session_resp = app
        .dispatch(common::empty_request_with_headers(
            Method::GET,
            "/auth/session",
            bearer_headers,
        ))
        .await;
    assert_eq!(
        session_resp.status(),
        StatusCode::OK,
        "require_auth must accept bearer session: {}",
        session_resp.body_str
    );
    assert_eq!(session_resp.json["session_type"], "bearer");
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
fn env_present(keys: &[&str]) -> bool {
    if keys.iter().any(|k| std::env::var(k).is_ok()) {
        return true;
    }
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    keys.iter().any(|k| std::env::var(k).is_ok())
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn live_postgres_bearer_journey() {
    if !env_present(&["DATABASE_URL"]) {
        eprintln!("SKIP live_postgres_bearer_journey: DATABASE_URL unset");
        return;
    }
    let Some(app) = common::setup_test_app().await else {
        return;
    };
    live_bearer_journey(&app).await;
}

#[cfg(all(feature = "mysql", feature = "axum"))]
#[tokio::test]
async fn live_mysql_bearer_journey() {
    if !env_present(&["MYSQL_DATABASE_URL", "MYSQL_URL"]) {
        eprintln!("SKIP live_mysql_bearer_journey: MYSQL_DATABASE_URL unset");
        return;
    }
    let app = common::setup_mysql_test_app().await;
    live_bearer_journey(&app).await;
}

#[cfg(all(feature = "mongodb", feature = "axum"))]
#[tokio::test]
async fn live_mongodb_bearer_journey() {
    if !env_present(&["MONGODB_URI", "MONGODB_URL", "MONGO_URL"]) {
        eprintln!("SKIP live_mongodb_bearer_journey: MONGODB_URI unset");
        return;
    }
    let app = common::setup_mongo_test_app().await;
    live_bearer_journey(&app).await;
    app.teardown_mongo().await;
}

// ─── Mongo fence race proofs (replica set; env-gated like live journeys) ────

#[cfg(all(feature = "mongodb", feature = "axum"))]
async fn mongo_race_app() -> Option<common::TestApp> {
    if !env_present(&["MONGODB_URI", "MONGODB_URL", "MONGO_URL"]) {
        eprintln!("SKIP mongo race test: MONGODB_URI unset");
        return None;
    }
    let app = common::setup_mongo_test_app().await;
    // Fences are inert on standalone pseudo-transactions: skip there.
    match app.state.store().begin().await {
        Ok(tx) => {
            let transactional = tx.is_transactional();
            let _ = tx.rollback().await;
            if !transactional {
                eprintln!("SKIP mongo race test: transactions unavailable (standalone)");
                app.teardown_mongo().await;
                return None;
            }
        }
        Err(_) => {
            eprintln!("SKIP mongo race test: transactions unavailable (standalone)");
            app.teardown_mongo().await;
            return None;
        }
    }
    Some(app)
}

#[cfg(all(feature = "mongodb", feature = "axum"))]
#[tokio::test]
async fn mongo_login_vs_reset_race_linearizes() {
    let Some(app) = mongo_race_app().await else {
        return;
    };
    let (email, password) = common::create_verified_user(&app).await;
    let proof = app
        .state
        .auth_service
        .login_with_proof(&email, &password)
        .await
        .expect("login proof");

    let session_service = app.state.session_service.clone();
    let (user_id, credential_hash) = (proof.user_id, proof.credential_hash.clone());
    let login_task = tokio::spawn(async move {
        session_service
            .create_session_checked(user_id, &credential_hash, "bearer", None, None)
            .await
    });

    let auth_service2 = app.state.auth_service.clone();
    let email2 = email.clone();
    let app_email = app.email_sender.clone();
    let reset_task = tokio::spawn(async move {
        auth_service2.request_password_reset(&email2).await?;
        let mut token = None;
        for _ in 0..30 {
            token = app_email.reset_token_for(&email2);
            if token.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let token = token.ok_or(AppError::Internal)?;
        let new_password = format!("{password}R1!");
        auth_service2.reset_password(&token, &new_password).await
    });

    let login_result = login_task.await.expect("login task panicked");
    let reset_result = reset_task.await.expect("reset task panicked");
    assert!(
        matches!(reset_result, Ok(())),
        "password reset must linearize successfully, got {reset_result:?}"
    );
    match login_result {
        Ok((_session, raw)) => {
            let after = app.state.session_service.get_session(&raw).await;
            assert!(
                after.is_err(),
                "session minted from the pre-reset proof must not survive the reset"
            );
        }
        Err(AppError::SessionInvalid) => {}
        Err(other) => panic!("login must linearize as SessionInvalid, got {other:?}"),
    }
    app.teardown_mongo().await;
}

#[cfg(all(feature = "mongodb", feature = "axum"))]
#[tokio::test]
async fn mongo_double_reset_request_leaves_single_live_token() {
    let Some(app) = mongo_race_app().await else {
        return;
    };
    let (email, _password) = common::create_verified_user(&app).await;

    let a = app.state.auth_service.clone();
    let b = app.state.auth_service.clone();
    let e1 = email.clone();
    let e2 = email.clone();
    let (r1, r2) = tokio::join!(
        async move { a.request_password_reset(&e1).await },
        async move { b.request_password_reset(&e2).await },
    );
    assert!(
        matches!(r1, Ok(())) && matches!(r2, Ok(())),
        "both requests Ok: {r1:?} {r2:?}"
    );

    // Collect every reset token the two requests emailed.
    let mut tokens: Vec<String> = Vec::new();
    for _ in 0..30 {
        tokens = app
            .email_sender
            .reset_calls()
            .iter()
            .filter(|p| p.to == email)
            .map(|p| p.token.clone())
            .collect();
        if tokens.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!tokens.is_empty(), "at least one reset email must arrive");
    tokens.sort();
    tokens.dedup();

    let mut successes = 0;
    for (i, token) in tokens.iter().enumerate() {
        let new_pw = format!("DoubleReset!_new{i}");
        if app
            .state
            .auth_service
            .reset_password(token, &new_pw)
            .await
            .is_ok()
        {
            successes += 1;
        }
    }
    assert_eq!(
        successes, 1,
        "exactly one live reset token must survive the race"
    );
    app.teardown_mongo().await;
}

#[cfg(all(feature = "mongodb", feature = "axum"))]
#[tokio::test]
async fn mongo_gate_vs_activation_race_linearizes() {
    let Some(app) = mongo_race_app().await else {
        return;
    };
    for _iteration in 0..5 {
        // Service-level signup/verify avoids the shared HTTP rate-limit bucket.
        let email = common::dynamic_email();
        let password = common::dynamic_password();
        app.state
            .auth_service
            .signup(&email, &password)
            .await
            .expect("signup");
        let mut verify_token = None;
        for _ in 0..30 {
            verify_token = app.email_sender.verification_token_for(&email);
            if verify_token.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        app.state
            .auth_service
            .verify_email(&verify_token.expect("verification email"))
            .await
            .expect("verify email");

        let proof = app
            .state
            .auth_service
            .login_with_proof(&email, &password)
            .await
            .expect("login proof");
        let enrolled = app
            .state
            .totp_service
            .enroll_totp(proof.user_id)
            .await
            .expect("enroll");
        let code = common::next_totp_code(&enrolled.secret_base32);

        let totp_service = app.state.totp_service.clone();
        let user_id = proof.user_id;
        let activation = tokio::spawn(async move {
            totp_service
                .confirm_enrollment(user_id, &code, "127.0.0.1")
                .await
        });
        let ip = common::dynamic_ip();
        let login_resp = app
            .post_json_with_ip(
                "/auth/login",
                serde_json::json!({ "email": email, "password": password }),
                &ip,
            )
            .await;
        let activation_result = activation.await.expect("activation task panicked");

        assert_eq!(
            login_resp.status(),
            axum::http::StatusCode::OK,
            "gate login must never surface a database conflict: {}",
            login_resp.body_str
        );
        let challenged = login_resp.json["two_factor_required"] == serde_json::json!(true);
        let cookie_prefix = format!("{}=", app.state.config.session.cookie_name);
        let has_session = login_resp
            .headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.starts_with(&cookie_prefix)));
        assert_ne!(
            challenged, has_session,
            "login must linearize to exactly one of session/challenge (challenged={challenged}, session={has_session}, activation={activation_result:?})"
        );
        assert!(
            matches!(activation_result, Ok(()) | Err(AppError::Database(_))),
            "activation must succeed or lose as a database conflict, got {activation_result:?}"
        );
    }
    app.teardown_mongo().await;
}
