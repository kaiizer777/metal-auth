use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    db::models::{
        EmailOutbox, OAuthAccount, PasswordResetToken, Session, TotpSecret, TwoFactorToken, User,
        VerificationToken,
    },
    error::AppError,
};

/// Storage operations on user accounts and authentication credentials.
#[async_trait]
pub trait UserStore: Send + Sync {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError>;
    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError>;
    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError>;
    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError>;
    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError>;
    /// Read the current `password_hash` holding the user row lock until the
    /// surrounding transaction ends: Postgres `FOR NO KEY UPDATE`, MySQL
    /// `FOR UPDATE`, Mongo a tx-scoped `$inc version` fence on the user
    /// document (a concurrent writer conflicts at commit; callers retry
    /// the whole transaction body on write conflict). Absent user -> `None`.
    /// On a non-transactional store (standalone pseudo-transaction) the
    /// fence is inert and this is a plain read.
    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError>;
}

/// Storage operations on user sessions and tokens.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError>;
    /// Plain read by token hash; takes no fence or lock on any backend.
    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError>;
    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError>;
    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError>;
    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError>;
    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError>;
    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError>;
    async fn delete_expired_sessions(&self) -> Result<u64, AppError>;
    /// Read one session by token hash and user id holding the session row
    /// lock until the surrounding transaction ends: Postgres/MySQL
    /// `FOR UPDATE`, Mongo a tx-scoped `$inc version` fence on the session
    /// document; absent session -> `None`; inert outside a real transaction.
    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<Session>, AppError>;
}

/// Storage operations for single-use email verification and password reset tokens.
#[async_trait]
pub trait TokenStore: Send + Sync {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError>;
    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError>;
    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError>;
    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError>;
    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError>;
}

/// Storage operations for transactional email outbox records.
#[async_trait]
pub trait OutboxStore: Send + Sync {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError>;
    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError>;
    async fn mark_outbox_sent(&self, id: Uuid) -> Result<(), AppError>;
    async fn record_outbox_retry(
        &self,
        id: Uuid,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError>;
    async fn mark_outbox_failed(&self, id: Uuid, error_log: &str) -> Result<(), AppError>;
    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError>;
    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError>;
    async fn recover_stale_processing(&self, stale_duration: Duration) -> Result<u64, AppError>;
}

/// Storage operations for federated OAuth accounts linked to users.
#[async_trait]
pub trait OAuthStore: Send + Sync {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError>;
    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError>;
    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError>;
    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError>;
}

/// Storage operations for TOTP two-factor authentication enrollments, codes, and challenges.
#[async_trait]
pub trait TotpStore: Send + Sync {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError>;
    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError>;
    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError>;
    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError>;
    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError>;
    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError>;
    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError>;
    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError>;
    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError>;
    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError>;
    /// Read `totp_secrets.enabled` holding a share lock on the secret row
    /// until the surrounding transaction ends: Postgres/MySQL `FOR SHARE`,
    /// Mongo a tx-scoped `$inc version` fence on the factor document, so a
    /// concurrent activation conflicts at commit (callers retry the whole
    /// transaction body). Absent row reads as `false` and is not fenced
    /// (PG parity: no row, no lock). Inert outside a real transaction.
    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError>;
    /// Enable exactly the pending secret the caller verified, fenced on
    /// user + encrypted secret + `enabled = false`. `false` means the row
    /// was replaced or already enabled; the caller re-reads to classify.
    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError>;
    /// Atomically remove one matched backup-code hash: Postgres jsonb
    /// `-`/`?`, MySQL `JSON_REMOVE`/`JSON_CONTAINS`, Mongo `$pull`.
    /// `false` means the hash was already spent.
    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError>;
    /// Delete the secret row and wipe the user's used-code log.
    /// Challenge tokens are the caller's separate concern.
    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError>;
    /// Prune used codes older than `prune_cutoff`, then insert the replay
    /// tombstone only while the database clock is before `window_end`:
    /// Postgres `clock_timestamp()`, MySQL `UTC_TIMESTAMP(6)`, Mongo the
    /// server clock from the `hello` reply's `localTime` (statement-time,
    /// read outside the client session; on mongos/failover it is the
    /// responding member's clock, the same single-source class as the
    /// SQL backends' database host).
    /// `Ok(false)` = window passed without inserting;
    /// `Err(TotpCodeReplayed)` = tombstone already present.
    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError>;
    /// Resolve a challenge token by hash without consuming it.
    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError>;
}

/// Transaction boundary granting sub-store access within an isolated atomic transaction.
#[async_trait]
pub trait StoreTx: Send + Sync {
    fn users(&mut self) -> &mut dyn UserStore;
    fn sessions(&mut self) -> &mut dyn SessionStore;
    fn tokens(&mut self) -> &mut dyn TokenStore;
    fn outbox(&mut self) -> &mut dyn OutboxStore;
    fn oauth(&mut self) -> &mut dyn OAuthStore;
    fn totp(&mut self) -> &mut dyn TotpStore;
    /// Serialize TOTP code consumption for one user until this transaction
    /// ends. Postgres: `pg_advisory_xact_lock` on the user id. MySQL:
    /// `GET_LOCK` on a per-user name, released by this transaction's
    /// commit/rollback wrapper only after the manual COMMIT/ROLLBACK on
    /// the same connection succeeds (never before, so a rival unblocked
    /// by the release only reads committed state) and, when the transaction is
    /// dropped without either (cancel, panic), by a release pass on the
    /// transaction's own connection before it returns to the pool.
    /// Mongo: no-op for the advisory lock itself — serialization comes
    /// from the `$inc version` fences in the locked reads, whose write
    /// conflicts at commit the caller retries (whole transaction body);
    /// the standalone opt-in has no serialization at all (fences inert).
    /// Note: standalone-opt-in `request_password_reset` still runs
    /// non-atomically (pre-existing documented opt-in weakness).
    async fn lock_totp_user(&mut self, user_id: Uuid) -> Result<(), AppError>;
    /// Read the current instant once inside this transaction: Postgres
    /// `clock_timestamp()`, MySQL `UTC_TIMESTAMP(6)` (never `NOW(6)`,
    /// which follows the session time zone), Mongo the server clock via
    /// `hello` `localTime` outside the client session.
    async fn now(&mut self) -> Result<DateTime<Utc>, AppError>;
    async fn commit(self: Box<Self>) -> Result<(), AppError>;
    async fn rollback(self: Box<Self>) -> Result<(), AppError>;
}

/// Root database storage handle providing access to domain sub-stores and transaction demarcation.
#[async_trait]
pub trait DatabaseStore: Send + Sync + std::fmt::Debug {
    fn backend(&self) -> crate::config::DatabaseBackend;
    fn users(&self) -> &dyn UserStore;
    fn sessions(&self) -> &dyn SessionStore;
    fn tokens(&self) -> &dyn TokenStore;
    fn outbox(&self) -> &dyn OutboxStore;
    fn oauth(&self) -> &dyn OAuthStore;
    fn totp(&self) -> &dyn TotpStore;
    async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError>;
    async fn ping(&self) -> Result<(), AppError>;
}
