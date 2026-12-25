use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{MySql, MySqlPool, Transaction};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    config::DatabaseBackend,
    db::{
        models::{
            EmailOutbox, OAuthAccount, PasswordResetToken, Session, TotpSecret, TwoFactorToken,
            User, VerificationToken,
        },
        store::{
            DatabaseStore, DualRateHitOutcome, OAuthStore, OutboxStore, RateHitOutcome,
            RateHitSpec, SessionStore, SharedStateStore, SharedTestClock, StoreTx, TokenStore,
            TotpStore, UserStore,
        },
    },
    error::AppError,
};

/// Bound on the per-user TOTP GET_LOCK wait (server-side seconds).
///
/// An unbounded wait turns an off-runtime drop leak (connection returned to
/// the pool still holding the session lock) into permanent per-user TOTP
/// denial plus pool exhaustion. 30s is 6x the 5s per-operation acquire
/// budget and covers DB jitter plus a short queue of serialized same-user
/// attempts; in-lock sections contain only DB ops plus AES/HMAC.
const TOTP_GET_LOCK_TIMEOUT_SECS: i64 = 30;

pub mod auth;
pub mod oauth;
pub mod outbox;
pub mod session;
pub mod shared;
pub mod totp;

/// Checks if a database error is a MySQL duplicate entry error (code 1062, SQLSTATE 23000, or error message).
pub fn is_mysql_duplicate_key_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            if db_err
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|mysql_err| mysql_err.number() == 1062)
            {
                return true;
            }
            if db_err.code().as_deref() == Some("1062") {
                return true;
            }
            let msg = db_err.message();
            if msg.contains("Duplicate entry") {
                return true;
            }
            if db_err.code().as_deref() == Some("23000") && msg.contains("Duplicate") {
                return true;
            }
            false
        }
        _ => false,
    }
}

/// MySQL-backed implementation of [`DatabaseStore`].
#[derive(Clone, Debug)]
pub struct MySqlStore {
    pool: MySqlPool,
    shared_test_clock: SharedTestClock,
}

impl MySqlStore {
    /// Creates a new `MySqlStore` wrapping the provided [`MySqlPool`].
    pub fn new(pool: MySqlPool) -> Self {
        Self {
            pool,
            shared_test_clock: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Returns a reference to the wrapped [`MySqlPool`].
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }
}

#[async_trait]
impl UserStore for MySqlStore {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError> {
        auth::create_user(&self.pool, email, password_hash).await
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
        auth::get_user_by_id(&self.pool, id).await
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        auth::get_user_by_email(&self.pool, email).await
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError> {
        auth::set_email_verified(&self.pool, user_id, verified).await
    }

    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        auth::update_password_hash(&self.pool, user_id, new_hash).await
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
        auth::delete_user(&self.pool, user_id).await
    }

    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError> {
        auth::get_password_hash_locked(&self.pool, user_id).await
    }

    async fn get_email_verified_locked(&self, user_id: Uuid) -> Result<Option<bool>, AppError> {
        auth::get_email_verified_locked(&self.pool, user_id).await
    }
}

#[async_trait]
impl SessionStore for MySqlStore {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError> {
        session::create_session(
            &self.pool,
            user_id,
            token_hash,
            session_type,
            csrf_token,
            absolute_expires_at,
        )
        .await
    }

    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError> {
        session::get_session_by_token_hash(&self.pool, token_hash).await
    }

    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        session::touch_session(&self.pool, session_id, last_active_at).await
    }

    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        session::rotate_session(
            &self.pool,
            session_id,
            new_token_hash,
            new_csrf_token,
            last_active_at,
        )
        .await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError> {
        session::delete_session(&self.pool, session_id).await
    }

    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError> {
        session::delete_by_token_hash(&self.pool, token_hash).await
    }

    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError> {
        session::delete_user_sessions(&self.pool, user_id).await
    }

    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError> {
        session::list_user_sessions(&self.pool, user_id).await
    }

    async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
        session::delete_expired_sessions(&self.pool).await
    }

    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<Session>, AppError> {
        session::get_session_locked(&self.pool, token_hash, user_id).await
    }
}

#[async_trait]
impl TokenStore for MySqlStore {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError> {
        auth::create_verification_token(&self.pool, user_id, token_hash, expires_at).await
    }

    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError> {
        let mut tx = self.pool.begin().await.map_err(AppError::from)?;
        let result = auth::consume_verification_token(&mut tx, token_hash).await?;
        tx.commit().await.map_err(AppError::from)?;
        Ok(result)
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError> {
        auth::create_password_reset_token(&self.pool, user_id, token_hash, expires_at).await
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError> {
        let mut tx = self.pool.begin().await.map_err(AppError::from)?;
        let result = auth::consume_password_reset_token(&mut tx, token_hash).await?;
        tx.commit().await.map_err(AppError::from)?;
        Ok(result)
    }

    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError> {
        auth::delete_user_password_reset_tokens(&self.pool, user_id).await
    }

    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        auth::delete_verification_tokens_for_user(&self.pool, user_id).await
    }

    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
        auth::delete_expired_verification_tokens(&self.pool).await
    }

    async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
        auth::delete_expired_password_reset_tokens(&self.pool).await
    }
}

#[async_trait]
impl OutboxStore for MySqlStore {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError> {
        outbox::insert_outbox(&self.pool, recipient, email_type, payload).await
    }

    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError> {
        outbox::claim_pending_outbox(&self.pool, batch_size, lock_duration).await
    }

    async fn mark_outbox_sent(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
    ) -> Result<(), AppError> {
        outbox::mark_outbox_sent(&self.pool, id, lease_deadline).await
    }

    async fn record_outbox_retry(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        outbox::record_outbox_retry(
            &self.pool,
            id,
            lease_deadline,
            retry_count,
            next_retry_at,
            error_log,
        )
        .await
    }

    async fn mark_outbox_failed(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        outbox::mark_outbox_failed(&self.pool, id, lease_deadline, error_log).await
    }

    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        outbox::cleanup_sent_outbox(&self.pool, retention_duration).await
    }

    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        outbox::cleanup_failed_outbox(&self.pool, retention_duration).await
    }

    async fn recover_stale_processing(&self, _stale_duration: Duration) -> Result<u64, AppError> {
        outbox::recover_stale_processing(&self.pool).await
    }
}

#[async_trait]
impl OAuthStore for MySqlStore {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError> {
        oauth::get_account(&self.pool, provider_id, provider_user_id).await
    }

    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        oauth::list_accounts_for_user(&self.pool, user_id).await
    }

    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError> {
        oauth::link_account(&self.pool, user_id, provider_id, provider_user_id, email).await
    }

    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError> {
        oauth::unlink_account(&self.pool, user_id, provider_id).await
    }
}

#[async_trait]
impl TotpStore for MySqlStore {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError> {
        totp::get_secret(&self.pool, user_id).await
    }

    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError> {
        // Concurrent enrollments can deadlock on lock order; InnoDB rolls
        // back the victim, so retry the whole transaction from a fresh begin.
        for attempt in 0..shared::MAX_TX_ATTEMPTS {
            // Callee consumes the value; a retry must re-issue it whole.
            let codes = backup_codes.clone();
            let attempt_result = async {
                let mut tx = self.pool.begin().await.map_err(AppError::from)?;
                let secret = totp::upsert_secret(&mut tx, user_id, encrypted_secret, codes).await?;
                tx.commit().await.map_err(AppError::from)?;
                Ok(secret)
            }
            .await;
            match attempt_result {
                Err(err) if attempt + 1 < shared::MAX_TX_ATTEMPTS && shared::is_deadlock(&err) => {
                    shared::backoff(attempt).await
                }
                result => return result,
            }
        }
        unreachable!("retry loop always returns")
    }

    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        totp::enable_totp(&self.pool, user_id).await
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        totp::disable_totp(&self.pool, user_id).await
    }

    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        totp::record_used_code(&self.pool, user_id, code_hash).await
    }

    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        totp::is_code_used(&self.pool, user_id, code_hash).await
    }

    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError> {
        totp::create_two_factor_token(&self.pool, user_id, token_hash, credential_hash, expires_at)
            .await
    }

    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let mut tx = self.pool.begin().await.map_err(AppError::from)?;
        let token = totp::consume_two_factor_token(&mut tx, token_hash).await?;
        tx.commit().await.map_err(AppError::from)?;
        Ok(token)
    }

    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        totp::delete_two_factor_tokens_for_user(&self.pool, user_id).await
    }

    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
        totp::prune_expired_two_factor_tokens(&self.pool).await
    }

    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError> {
        totp::prune_used_codes(&self.pool, max_age).await
    }

    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError> {
        totp::is_totp_enabled_locked(&self.pool, user_id).await
    }

    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError> {
        totp::activate_pending_secret(&self.pool, user_id, encrypted_secret).await
    }

    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError> {
        totp::consume_backup_code(&self.pool, user_id, matched_hash).await
    }

    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await.map_err(AppError::from)?;
        totp::delete_secret_and_used_codes(&mut tx, user_id).await?;
        tx.commit().await.map_err(AppError::from)
    }

    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        let mut tx = self.pool.begin().await.map_err(AppError::from)?;
        let recorded = totp::record_used_code_guarded(
            &mut tx,
            user_id,
            code_hash,
            used_at,
            window_end,
            prune_cutoff,
        )
        .await?;
        tx.commit().await.map_err(AppError::from)?;
        Ok(recorded)
    }

    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        totp::peek_two_factor_token(&self.pool, token_hash).await
    }
}

#[async_trait]
impl SharedStateStore for MySqlStore {
    fn now(&self) -> DateTime<Utc> {
        crate::db::store::test_clock_now(&self.shared_test_clock).unwrap_or_else(Utc::now)
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn set_test_now(&self, now: Option<DateTime<Utc>>) {
        if let Ok(mut guard) = self.shared_test_clock.lock() {
            *guard = now;
        }
    }

    async fn record_rate_hit(
        &self,
        key: &str,
        window: Duration,
        max_attempts: u32,
        cooldown: Option<Duration>,
        max_entries: usize,
    ) -> Result<RateHitOutcome, AppError> {
        shared::record_rate_hit(
            &self.pool,
            &self.shared_test_clock,
            key,
            window,
            max_attempts,
            cooldown,
            max_entries,
        )
        .await
    }

    async fn record_rate_hits_dual(
        &self,
        first_key: &str,
        first: RateHitSpec,
        second_key: &str,
        second: RateHitSpec,
        max_entries: usize,
    ) -> Result<DualRateHitOutcome, AppError> {
        shared::record_rate_hits_dual(
            &self.pool,
            &self.shared_test_clock,
            first_key,
            first,
            second_key,
            second,
            max_entries,
        )
        .await
    }

    async fn pop_rate_attempt(&self, key: &str, window: Duration) -> Result<(), AppError> {
        shared::pop_rate_attempt(&self.pool, &self.shared_test_clock, key, window).await
    }

    async fn reset_rate_key(&self, key: &str) -> Result<(), AppError> {
        shared::reset_rate_key(&self.pool, key).await
    }

    async fn remaining_cooldown(&self, key: &str) -> Result<Option<u64>, AppError> {
        shared::remaining_cooldown(&self.pool, &self.shared_test_clock, key).await
    }

    async fn prune_expired(&self) -> Result<u64, AppError> {
        shared::prune_expired(&self.pool, &self.shared_test_clock).await
    }

    async fn claim_oauth_state(
        &self,
        token_hash: [u8; 32],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        shared::claim_oauth_state(&self.pool, token_hash, expires_at).await
    }
}

#[async_trait]
impl DatabaseStore for MySqlStore {
    fn backend(&self) -> DatabaseBackend {
        DatabaseBackend::Mysql
    }

    fn users(&self) -> &dyn UserStore {
        self
    }

    fn sessions(&self) -> &dyn SessionStore {
        self
    }

    fn tokens(&self) -> &dyn TokenStore {
        self
    }

    fn outbox(&self) -> &dyn OutboxStore {
        self
    }

    fn oauth(&self) -> &dyn OAuthStore {
        self
    }

    fn totp(&self) -> &dyn TotpStore {
        self
    }

    fn shared_state_store(&self) -> Arc<dyn SharedStateStore> {
        Arc::new(self.clone())
    }

    async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError> {
        let tx = self.pool.begin().await.map_err(AppError::from)?;
        Ok(Box::new(MySqlTx::new(tx)))
    }

    async fn ping(&self) -> Result<(), AppError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(AppError::from)?;
        Ok(())
    }
}

/// Transaction boundary wrapper for MySQL.
pub struct MySqlTx {
    tx: Arc<Mutex<Option<Transaction<'static, MySql>>>>,
    /// Names recorded before `GET_LOCK` is awaited, so a cancelled
    /// acquisition still shows up for the drop-release pass. Membership
    /// alone does not prove ownership.
    totp_locks: Arc<Mutex<Vec<String>>>,
    /// Names whose `GET_LOCK` returned 1 on this transaction. Only these
    /// may short-circuit a repeat acquisition as already held.
    totp_locks_confirmed: Arc<Mutex<Vec<String>>>,
    active: AtomicBool,
}

impl MySqlTx {
    pub fn new(tx: Transaction<'static, MySql>) -> Self {
        Self {
            tx: Arc::new(Mutex::new(Some(tx))),
            totp_locks: Arc::new(Mutex::new(Vec::new())),
            totp_locks_confirmed: Arc::new(Mutex::new(Vec::new())),
            active: AtomicBool::new(true),
        }
    }

    async fn release_totp_locks_on(
        tx: &mut Transaction<'static, MySql>,
        names: &[String],
    ) -> Result<(), AppError> {
        for name in names {
            sqlx::query("SELECT RELEASE_LOCK(?)")
                .bind(name)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from)?;
        }
        Ok(())
    }
}

/// Whether a lock name may short-circuit, must be acquired, or proves a
/// cancelled acquisition whose outcome is unknown to this transaction.
#[derive(Debug, PartialEq, Eq)]
enum LockAcquire {
    Confirmed,
    Fresh,
    PendingCancelled,
}

fn lock_acquire_decision(confirmed: bool, pending: bool) -> LockAcquire {
    if confirmed {
        LockAcquire::Confirmed
    } else if pending {
        LockAcquire::PendingCancelled
    } else {
        LockAcquire::Fresh
    }
}

/// Whether a dropped tx still owes its connection a `RELEASE_LOCK` pass:
/// never after a settled commit/rollback, and not when no lock is held.
/// `held: None` (lock list contended at drop) releases conservatively —
/// re-releasing an unheld name is a no-op.
fn drop_release_pending(active: bool, held: Option<usize>) -> bool {
    active && held != Some(0)
}

impl Drop for MySqlTx {
    fn drop(&mut self) {
        let was_active = self.active.swap(false, Ordering::SeqCst);
        let held = self.totp_locks.try_lock().map(|held| held.len()).ok();
        if !drop_release_pending(was_active, held) {
            return;
        }
        // GET_LOCK is session-scoped: it survives rollback and returning
        // the connection to the pool. A tx dropped without commit/rollback
        // (cancel, panic) must release on its own connection before the
        // connection is reused, so the release task owns the tx Arc —
        // the connection cannot return to the pool ahead of it.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            // Off-runtime drop: sqlx 0.9.1 pool return is synchronous, so
            // this connection goes idle still holding GET_LOCK (the queued
            // rollback does not release it) and no spawned release can run
            // here. Surface it, never swallow it.
            tracing::error!(
                event = "totp_lock_release_skipped_no_runtime",
                "MySqlTx dropped with held TOTP locks and no runtime handle; \
                 session locks may leak on the pooled connection"
            );
            return;
        };
        let tx = Arc::clone(&self.tx);
        let locks = Arc::clone(&self.totp_locks);
        handle.spawn(async move {
            let names: Vec<String> = locks.lock().await.clone();
            if names.is_empty() {
                return;
            }
            let mut guard = tx.lock().await;
            if let Some(tx) = guard.as_mut() {
                for name in &names {
                    let _ = sqlx::query("SELECT RELEASE_LOCK(?)")
                        .bind(name)
                        .execute(&mut **tx)
                        .await;
                }
            }
        });
    }
}

#[async_trait]
impl UserStore for MySqlTx {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::create_user(&mut **tx, email, password_hash).await
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::get_user_by_id(&mut **tx, id).await
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::get_user_by_email(&mut **tx, email).await
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::set_email_verified(&mut **tx, user_id, verified).await
    }

    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::update_password_hash(&mut **tx, user_id, new_hash).await
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::delete_user(&mut **tx, user_id).await
    }

    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::get_password_hash_locked(&mut **tx, user_id).await
    }

    async fn get_email_verified_locked(&self, user_id: Uuid) -> Result<Option<bool>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::get_email_verified_locked(&mut **tx, user_id).await
    }
}

#[async_trait]
impl SessionStore for MySqlTx {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::create_session(
            &mut **tx,
            user_id,
            token_hash,
            session_type,
            csrf_token,
            absolute_expires_at,
        )
        .await
    }

    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::get_session_by_token_hash(&mut **tx, token_hash).await
    }

    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::touch_session(&mut **tx, session_id, last_active_at).await
    }

    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::rotate_session(
            &mut **tx,
            session_id,
            new_token_hash,
            new_csrf_token,
            last_active_at,
        )
        .await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::delete_session(&mut **tx, session_id).await
    }

    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::delete_by_token_hash(&mut **tx, token_hash).await
    }

    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::delete_user_sessions(&mut **tx, user_id).await
    }

    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::list_user_sessions(&mut **tx, user_id).await
    }

    async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::delete_expired_sessions(&mut **tx).await
    }

    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<Session>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        session::get_session_locked(&mut **tx, token_hash, user_id).await
    }
}

#[async_trait]
impl TokenStore for MySqlTx {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::create_verification_token(&mut **tx, user_id, token_hash, expires_at).await
    }

    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::consume_verification_token(tx, token_hash).await
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::create_password_reset_token(&mut **tx, user_id, token_hash, expires_at).await
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::consume_password_reset_token(tx, token_hash).await
    }

    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::delete_user_password_reset_tokens(&mut **tx, user_id).await
    }

    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::delete_verification_tokens_for_user(&mut **tx, user_id).await
    }

    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::delete_expired_verification_tokens(&mut **tx).await
    }

    async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        auth::delete_expired_password_reset_tokens(&mut **tx).await
    }
}

#[async_trait]
impl OutboxStore for MySqlTx {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::insert_outbox(&mut **tx, recipient, email_type, payload).await
    }

    async fn claim_pending_outbox(
        &self,
        _batch_size: u32,
        _lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError> {
        Err(AppError::Database(crate::db::DbError::new(
            "outbox batch claiming is not supported inside a child transaction",
        )))
    }

    async fn mark_outbox_sent(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::mark_outbox_sent(&mut **tx, id, lease_deadline).await
    }

    async fn record_outbox_retry(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::record_outbox_retry(
            &mut **tx,
            id,
            lease_deadline,
            retry_count,
            next_retry_at,
            error_log,
        )
        .await
    }

    async fn mark_outbox_failed(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::mark_outbox_failed(&mut **tx, id, lease_deadline, error_log).await
    }

    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::cleanup_sent_outbox(&mut **tx, retention_duration).await
    }

    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        outbox::cleanup_failed_outbox(&mut **tx, retention_duration).await
    }

    async fn recover_stale_processing(&self, _stale_duration: Duration) -> Result<u64, AppError> {
        Err(AppError::Database(crate::db::DbError::new(
            "stale outbox recovery is not supported inside a child transaction",
        )))
    }
}

#[async_trait]
impl OAuthStore for MySqlTx {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        oauth::get_account(&mut **tx, provider_id, provider_user_id).await
    }

    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        oauth::list_accounts_for_user(&mut **tx, user_id).await
    }

    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        oauth::link_account(&mut **tx, user_id, provider_id, provider_user_id, email).await
    }

    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        oauth::unlink_account(&mut **tx, user_id, provider_id).await
    }
}

#[async_trait]
impl TotpStore for MySqlTx {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::get_secret(&mut **tx, user_id).await
    }

    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::upsert_secret(tx, user_id, encrypted_secret, backup_codes).await
    }

    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::enable_totp(&mut **tx, user_id).await
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::disable_totp(&mut **tx, user_id).await
    }

    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::record_used_code(&mut **tx, user_id, code_hash).await
    }

    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::is_code_used(&mut **tx, user_id, code_hash).await
    }

    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::create_two_factor_token(&mut **tx, user_id, token_hash, credential_hash, expires_at)
            .await
    }

    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::consume_two_factor_token(tx, token_hash).await
    }

    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::delete_two_factor_tokens_for_user(&mut **tx, user_id).await
    }

    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::prune_expired_two_factor_tokens(&mut **tx).await
    }

    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::prune_used_codes(&mut **tx, max_age).await
    }

    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::is_totp_enabled_locked(&mut **tx, user_id).await
    }

    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::activate_pending_secret(&mut **tx, user_id, encrypted_secret).await
    }

    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::consume_backup_code(&mut **tx, user_id, matched_hash).await
    }

    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::delete_secret_and_used_codes(tx, user_id).await
    }

    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::record_used_code_guarded(tx, user_id, code_hash, used_at, window_end, prune_cutoff)
            .await
    }

    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        totp::peek_two_factor_token(&mut **tx, token_hash).await
    }
}

#[async_trait]
impl StoreTx for MySqlTx {
    fn users(&mut self) -> &mut dyn UserStore {
        self
    }

    fn sessions(&mut self) -> &mut dyn SessionStore {
        self
    }

    fn tokens(&mut self) -> &mut dyn TokenStore {
        self
    }

    fn outbox(&mut self) -> &mut dyn OutboxStore {
        self
    }

    fn oauth(&mut self) -> &mut dyn OAuthStore {
        self
    }

    fn totp(&mut self) -> &mut dyn TotpStore {
        self
    }

    fn is_transactional(&self) -> bool {
        true
    }

    async fn lock_totp_user(&mut self, user_id: Uuid) -> Result<(), AppError> {
        // `metal-auth-totp-` + 36-char uuid fits MySQL's 64-char lock-name cap.
        let name = format!("metal-auth-totp-{user_id}");
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        {
            let confirmed = self.totp_locks_confirmed.lock().await.contains(&name);
            let mut held = self.totp_locks.lock().await;
            match lock_acquire_decision(confirmed, held.contains(&name)) {
                LockAcquire::Confirmed => {
                    // Session-scoped GET_LOCK is reentrant; one hold mirrors the
                    // Postgres transaction lock taken for the same key.
                    return Ok(());
                }
                LockAcquire::PendingCancelled => {
                    // A previous acquisition on this transaction was cancelled
                    // in flight: the name is recorded for cleanup but ownership
                    // was never confirmed, and another session may still hold
                    // the lock. Reject reuse instead of falsely succeeding;
                    // the caller must roll this transaction back.
                    return Err(AppError::Database(crate::db::DbError::new(
                        "per-user TOTP lock acquisition was cancelled; transaction must be rolled back",
                    )));
                }
                LockAcquire::Fresh => {}
            }
            // Record before awaiting GET_LOCK: cancelling that await drops
            // this future before the cleanup below can run, and Drop must
            // still see the name and release on this session. RELEASE_LOCK
            // by a non-holder is a no-op, so a provably failed acquisition
            // (error reply, or a result other than 1) removes the name
            // again here instead of leaving a spurious pending release —
            // or a false "already held" hit on a retry.
            held.push(name.clone());
        }
        let acquired: Result<Option<i64>, sqlx::Error> =
            sqlx::query_scalar("SELECT GET_LOCK(?, ?)")
                .bind(&name)
                .bind(TOTP_GET_LOCK_TIMEOUT_SECS)
                .fetch_optional(&mut **tx)
                .await;
        if !matches!(acquired, Ok(Some(1))) {
            self.totp_locks.lock().await.retain(|held| held != &name);
            return match acquired {
                Err(err) => Err(AppError::from(err)),
                _ => Err(AppError::Database(crate::db::DbError::new(
                    "failed to acquire per-user TOTP lock",
                ))),
            };
        }
        self.totp_locks_confirmed.lock().await.push(name);
        Ok(())
    }

    async fn now(&mut self) -> Result<DateTime<Utc>, AppError> {
        let mut guard = self.tx.lock().await;
        let tx = guard.as_mut().ok_or(AppError::Internal)?;
        let stamp: Option<chrono::NaiveDateTime> = sqlx::query_scalar("SELECT UTC_TIMESTAMP(6)")
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from)?;
        stamp.map(|stamp| stamp.and_utc()).ok_or(AppError::Internal)
    }

    async fn commit(self: Box<Self>) -> Result<(), AppError> {
        let names = self.totp_locks.lock().await.clone();
        {
            let mut guard = self.tx.lock().await;
            if let Some(tx) = guard.as_mut() {
                // End the transaction on this connection first. A rival
                // unblocked by RELEASE_LOCK must only ever read committed
                // state, so no release may precede a successful COMMIT.
                // Manual-end failure: no release here, `active` stays true
                // and the names stay recorded so Drop-release owns cleanup.
                sqlx::query("COMMIT")
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from)?;
                // Release failure after a successful COMMIT: propagate with
                // names still recorded so Drop retries harmlessly
                // (RELEASE_LOCK by a non-holder is a no-op).
                Self::release_totp_locks_on(tx, &names).await?;
                self.totp_locks.lock().await.clear();
                self.totp_locks_confirmed.lock().await.clear();
            }
        }
        let mut guard = self.tx.lock().await;
        if let Some(tx) = guard.take() {
            // Executor surrendered below: a failure or cancel from here must
            // not make Drop re-release on a connection this tx no longer owns.
            // The second COMMIT is a no-op in autocommit and keeps sqlx state valid.
            self.active.store(false, Ordering::SeqCst);
            tx.commit().await.map_err(AppError::from)?;
        }
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> Result<(), AppError> {
        let names = self.totp_locks.lock().await.clone();
        {
            let mut guard = self.tx.lock().await;
            if let Some(tx) = guard.as_mut() {
                sqlx::query("ROLLBACK")
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from)?;
                Self::release_totp_locks_on(tx, &names).await?;
                self.totp_locks.lock().await.clear();
                self.totp_locks_confirmed.lock().await.clear();
            }
        }
        let mut guard = self.tx.lock().await;
        if let Some(tx) = guard.take() {
            self.active.store(false, Ordering::SeqCst);
            tx.rollback().await.map_err(AppError::from)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use std::error::Error as StdError;
    use std::fmt;

    #[derive(Debug)]
    struct MockDbError {
        code: Option<String>,
        message: String,
    }

    impl fmt::Display for MockDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.message)
        }
    }

    impl StdError for MockDbError {}

    impl sqlx::error::DatabaseError for MockDbError {
        fn message(&self) -> &str {
            &self.message
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            self.code.as_deref().map(Cow::Borrowed)
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }
    }

    fn make_db_err(code: Option<&str>, message: &str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(MockDbError {
            code: code.map(ToString::to_string),
            message: message.to_string(),
        }))
    }

    #[test]
    fn test_duplicate_key_by_error_code_1062() {
        let err = make_db_err(Some("1062"), "Some error message");
        assert!(is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn test_duplicate_key_by_message_content() {
        let err = make_db_err(
            None,
            "Duplicate entry 'alice@example.com' for key 'users.email'",
        );
        assert!(is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn test_duplicate_key_by_sqlstate_23000_and_duplicate_msg() {
        let err = make_db_err(Some("23000"), "Operation failed: Duplicate record");
        assert!(is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn test_sqlstate_23000_without_duplicate_keyword_returns_false() {
        let err = make_db_err(Some("23000"), "Foreign key constraint fails");
        assert!(!is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn test_unrelated_database_error_returns_false_without_panic() {
        let err = make_db_err(Some("1146"), "Table 'test.users' doesn't exist");
        assert!(!is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn test_non_database_error_returns_false() {
        let err = sqlx::Error::RowNotFound;
        assert!(!is_mysql_duplicate_key_error(&err));
    }

    #[test]
    fn dropped_active_tx_with_locks_releases_on_drop() {
        assert!(drop_release_pending(true, Some(1)));
    }

    #[test]
    fn settled_tx_skips_drop_release() {
        assert!(!drop_release_pending(false, Some(1)));
        assert!(!drop_release_pending(false, None));
    }

    #[test]
    fn active_tx_without_locks_skips_drop_release() {
        assert!(!drop_release_pending(true, Some(0)));
    }

    #[test]
    fn contended_lock_list_releases_conservatively() {
        assert!(drop_release_pending(true, None));
    }

    #[test]
    fn confirmed_lock_short_circuits_reacquisition() {
        assert_eq!(lock_acquire_decision(true, true), LockAcquire::Confirmed);
        assert_eq!(lock_acquire_decision(true, false), LockAcquire::Confirmed);
    }

    #[test]
    fn pending_unconfirmed_lock_rejects_reuse() {
        // Recorded for cleanup but never confirmed: another transaction may
        // still hold the lock, so a retry must not report success.
        assert_eq!(
            lock_acquire_decision(false, true),
            LockAcquire::PendingCancelled
        );
    }

    #[test]
    fn unrecorded_lock_acquires_fresh() {
        assert_eq!(lock_acquire_decision(false, false), LockAcquire::Fresh);
    }
}
