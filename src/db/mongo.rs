//! Native MongoDB 6.0+ adapter implementing all stores.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use bson::doc;
use chrono::{DateTime, Utc};
use mongodb::{Client, Database};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    config::{Config, DatabaseBackend},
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

#[allow(clippy::needless_option_as_deref)]
pub mod auth;
pub mod indexes;
pub mod models;
#[allow(clippy::needless_option_as_deref)]
pub mod oauth;
#[allow(clippy::needless_option_as_deref)]
pub mod outbox;
#[allow(clippy::needless_option_as_deref)]
pub mod session;
pub mod shared;
#[allow(clippy::needless_option_as_deref)]
pub mod totp;

pub use indexes::ensure_indexes;
pub use models::*;

/// Budget for one store operation, the same wall-clock limit the SQL pools apply on acquire.
///
/// The driver exposes no checkout bound (`waitQueueTimeoutMS` is unsupported), so a whole
/// call is bounded instead; a caller that needs longer must not get it silently. Applies to
/// every [`MongoStore`] call and, through [`MongoTx::operation_budget`], to every transaction
/// body operation including commit and rollback. The budget bounds the wait for a result, not
/// the server's execution: a write that trips it, commit included, reports
/// `DatabaseUnavailable` even though the server may already have applied it.
async fn bounded<F, T>(future: F) -> Result<T, AppError>
where
    F: std::future::Future<Output = Result<T, AppError>> + Send + 'static,
    T: Send + 'static,
{
    bounded_with(crate::db::DEFAULT_ACQUIRE_TIMEOUT, future).await
}

/// Applies `budget` to the caller's await without ever dropping the driver future.
///
/// The driver documents dropped operation futures as unsupported, and a dropped call can leave
/// session or transaction state inconsistent for the next request on the same client. The
/// operation therefore runs to completion on its own task and only the `JoinHandle` wait is
/// timed out: a call that trips the budget returns `DatabaseUnavailable` while the task keeps
/// polling, so the caller's operation data must be owned rather than borrowed from `self`.
async fn bounded_with<F, T>(budget: Duration, future: F) -> Result<T, AppError>
where
    F: std::future::Future<Output = Result<T, AppError>> + Send + 'static,
    T: Send + 'static,
{
    match tokio::time::timeout(budget, tokio::spawn(future)).await {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => Err(task_terminated(err)),
        Err(_) => Err(budget_elapsed(budget)),
    }
}

fn budget_elapsed(budget: Duration) -> AppError {
    AppError::DatabaseUnavailable(crate::db::DbError::new(format!(
        "mongodb operation exceeded the {}ms budget",
        budget.as_millis()
    )))
}

/// Extracts the responding member's wall clock from a `hello` reply.
/// Missing or malformed `localTime` is `Internal` (fail-closed), mirroring
/// the MySQL null-stamp precedent.
fn parse_hello_local_time(reply: &bson::Document) -> Result<DateTime<Utc>, AppError> {
    reply
        .get_datetime("localTime")
        .map(|local_time| local_time.to_chrono())
        .map_err(|_| AppError::Internal)
}

/// Current wall-clock instant on the MongoDB server, read at statement
/// execution time via `hello` (the `localTime` field), outside any client
/// session — the analogue of Postgres `clock_timestamp()`. Arbitration
/// sites only; callers bound the call with their operation budget.
/// Transport/driver errors map to `Database` like every other Mongo op.
pub(crate) async fn server_now(db: &Database) -> Result<DateTime<Utc>, AppError> {
    let reply = db
        .run_command(doc! { "hello": 1 })
        .await
        .map_err(AppError::from)?;
    parse_hello_local_time(&reply)
}

fn task_terminated(err: tokio::task::JoinError) -> AppError {
    tracing::error!(error = %err, "mongodb operation task terminated");
    AppError::Internal
}

/// Returns true if the MongoDB error represents a duplicate key error (code 11000).
pub fn is_duplicate_key_error(err: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    match *err.kind {
        ErrorKind::Write(WriteFailure::WriteError(ref write_err)) => write_err.code == 11000,
        ErrorKind::InsertMany(ref insert_err) => {
            if let Some(ref write_errors) = insert_err.write_errors {
                write_errors.iter().any(|e| e.code == 11000)
            } else {
                false
            }
        }
        ErrorKind::Command(ref cmd_err) => cmd_err.code == 11000,
        ErrorKind::Custom(ref any) => {
            if let Some(s) = any.downcast_ref::<&'static str>() {
                s.contains("E11000") || s.contains("duplicate key error")
            } else if let Some(s) = any.downcast_ref::<String>() {
                s.contains("E11000") || s.contains("duplicate key error")
            } else {
                false
            }
        }
        _ => {
            let msg = err.to_string();
            msg.contains("E11000") || msg.contains("duplicate key error")
        }
    }
}

/// MongoDB database store adapter.
#[derive(Clone, Debug)]
pub struct MongoStore {
    client: Client,
    db: Database,
    is_replica_set: bool,
    allow_non_transactional_standalone: bool,
    shared_test_clock: SharedTestClock,
}

impl MongoStore {
    /// Creates a new `MongoStore` wrapping the provided [`Client`] and target database.
    pub fn new(
        client: Client,
        database_name: &str,
        is_replica_set: bool,
        allow_non_transactional_standalone: bool,
    ) -> Self {
        let db = client.database(database_name);
        Self {
            client,
            db,
            is_replica_set,
            allow_non_transactional_standalone,
            shared_test_clock: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn is_replica_set(&self) -> bool {
        self.is_replica_set
    }

    pub fn allow_non_transactional_standalone(&self) -> bool {
        self.allow_non_transactional_standalone
    }
}

/// Initializes a MongoDB store using configuration parameters from [`Config`].
pub async fn init_mongo_store(cfg: &Config) -> Result<MongoStore, AppError> {
    let mongo_cfg = cfg.mongo.as_ref().cloned().unwrap_or_default();
    let mut client_options = mongodb::options::ClientOptions::parse(&cfg.database_url)
        .await
        .map_err(AppError::from)?;

    client_options.connect_timeout = Some(Duration::from_secs(5));
    client_options.server_selection_timeout = Some(Duration::from_secs(5));
    if cfg.max_connections > 0 {
        client_options.max_pool_size = Some(cfg.max_connections);
    }
    if cfg.min_connections > 0 {
        client_options.min_pool_size = Some(cfg.min_connections);
    }

    let client = Client::with_options(client_options).map_err(AppError::from)?;
    let db = client.database(&mongo_cfg.database_name);

    // Verify connectivity with ping
    db.run_command(doc! { "ping": 1 })
        .await
        .map_err(AppError::from)?;

    // Probe topology via hello command
    let hello_doc = db
        .run_command(doc! { "hello": 1 })
        .await
        .map_err(AppError::from)?;
    let is_replica_set = hello_doc.contains_key("setName")
        || hello_doc
            .get_str("msg")
            .map(|m| m == "isdbgrid")
            .unwrap_or(false);

    // Ensure idempotent indexes
    ensure_indexes(&db).await?;

    Ok(MongoStore::new(
        client,
        &mongo_cfg.database_name,
        is_replica_set,
        mongo_cfg.allow_non_transactional_standalone,
    ))
}

// ─── Sub-store delegation for MongoStore (session = None) ───────────────────

#[async_trait]
impl UserStore for MongoStore {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError> {
        let db = self.db.clone();
        let email = email.to_owned();
        let password_hash = password_hash.to_owned();
        bounded(async move { auth::create_user(&db, None, &email, &password_hash).await }).await
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::get_user_by_id(&db, None, id).await }).await
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        let db = self.db.clone();
        let email = email.to_owned();
        bounded(async move { auth::get_user_by_email(&db, None, &email).await }).await
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move { auth::set_email_verified(&db, None, user_id, verified).await }).await
    }

    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        let db = self.db.clone();
        let new_hash = new_hash.to_owned();
        bounded(async move { auth::update_password_hash(&db, None, user_id, &new_hash).await })
            .await
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
        let db = self.db.clone();
        let client = self.client.clone();
        let is_replica_set = self.is_replica_set;
        let allow_non_transactional_standalone = self.allow_non_transactional_standalone;
        bounded_with(crate::db::DEFAULT_ACQUIRE_TIMEOUT, async move {
            if is_replica_set {
                let mut session = client.start_session().await.map_err(AppError::from)?;
                session
                    .start_transaction()
                    .selection_criteria(mongodb::options::SelectionCriteria::ReadPreference(
                        mongodb::options::ReadPreference::Primary,
                    ))
                    .await
                    .map_err(AppError::from)?;
                match auth::delete_user(&db, Some(&mut session), user_id).await {
                    Ok(deleted) => {
                        session.commit_transaction().await.map_err(AppError::from)?;
                        Ok(deleted)
                    }
                    Err(e) => {
                        let _ = session.abort_transaction().await;
                        Err(e)
                    }
                }
            } else if allow_non_transactional_standalone {
                auth::delete_user(&db, None, user_id).await
            } else {
                // A non-transactional cascade can half-commit (e.g. a silent
                // 2FA downgrade), so standalone requires the explicit opt-in.
                Err(AppError::TransactionNotSupported)
            }
        })
        .await
    }

    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::get_password_hash_locked(&db, None, user_id).await }).await
    }

    async fn get_email_verified_locked(&self, user_id: Uuid) -> Result<Option<bool>, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::get_email_verified_locked(&db, None, user_id).await }).await
    }
}

#[async_trait]
impl SessionStore for MongoStore {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_owned();
        let session_type = session_type.to_owned();
        let csrf_token = csrf_token.map(str::to_owned);
        bounded(async move {
            session::create_session(
                &db,
                None,
                user_id,
                &token_hash,
                &session_type,
                csrf_token.as_deref(),
                absolute_expires_at,
            )
            .await
        })
        .await
    }

    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_owned();
        bounded(async move { session::get_session_by_token_hash(&db, None, &token_hash).await })
            .await
    }

    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move { session::touch_session(&db, None, session_id, last_active_at).await })
            .await
    }

    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let db = self.db.clone();
        let new_token_hash = new_token_hash.to_owned();
        let new_csrf_token = new_csrf_token.map(str::to_owned);
        bounded(async move {
            session::rotate_session(
                &db,
                None,
                session_id,
                &new_token_hash,
                new_csrf_token.as_deref(),
                last_active_at,
            )
            .await
        })
        .await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move {
            session::delete_session(&db, None, session_id)
                .await
                .map(|_| ())
        })
        .await
    }

    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_owned();
        bounded(async move { session::delete_by_token_hash(&db, None, &token_hash).await }).await
    }

    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { session::delete_user_sessions(&db, None, user_id).await }).await
    }

    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError> {
        let db = self.db.clone();
        bounded(async move { session::list_user_sessions(&db, None, user_id).await }).await
    }

    async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { session::delete_expired_sessions(&db, None).await }).await
    }

    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<Session>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_owned();
        bounded(async move { session::get_session_locked(&db, None, &token_hash, user_id).await })
            .await
    }
}

#[async_trait]
impl TokenStore for MongoStore {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move {
            auth::create_verification_token(&db, None, user_id, &token_hash, expires_at).await
        })
        .await
    }

    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move { auth::consume_verification_token(&db, None, &token_hash).await }).await
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move {
            auth::create_password_reset_token(&db, None, user_id, &token_hash, expires_at).await
        })
        .await
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move { auth::consume_password_reset_token(&db, None, &token_hash).await })
            .await
    }

    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::delete_user_password_reset_tokens(&db, None, user_id).await })
            .await
    }

    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::delete_verification_tokens_for_user(&db, None, user_id).await })
            .await
    }

    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { auth::delete_expired_verification_tokens(&db, None).await }).await
    }

    async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
        // The `idx_password_reset_tokens_ttl` TTL index reaps expired tokens.
        Ok(0)
    }
}

#[async_trait]
impl OutboxStore for MongoStore {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError> {
        let db = self.db.clone();
        let recipient = recipient.to_owned();
        let email_type = email_type.to_owned();
        bounded(
            async move { outbox::insert_outbox(&db, None, &recipient, &email_type, payload).await },
        )
        .await
    }

    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError> {
        outbox::claim_pending_outbox(
            &self.db,
            None,
            batch_size,
            lock_duration,
            crate::db::DEFAULT_ACQUIRE_TIMEOUT,
        )
        .await
    }

    async fn mark_outbox_sent(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move { outbox::mark_outbox_sent(&db, None, id, lease_deadline).await }).await
    }

    async fn record_outbox_retry(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let db = self.db.clone();
        let error_log = error_log.to_owned();
        bounded(async move {
            outbox::record_outbox_retry(
                &db,
                None,
                id,
                lease_deadline,
                retry_count,
                next_retry_at,
                &error_log,
            )
            .await
        })
        .await
    }

    async fn mark_outbox_failed(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        let db = self.db.clone();
        let error_log = error_log.to_owned();
        bounded(async move {
            outbox::mark_outbox_failed(&db, None, id, lease_deadline, &error_log).await
        })
        .await
    }

    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { outbox::cleanup_sent_outbox(&db, None, retention_duration).await })
            .await
    }

    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { outbox::cleanup_failed_outbox(&db, None, retention_duration).await })
            .await
    }

    async fn recover_stale_processing(&self, stale_duration: Duration) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { outbox::recover_stale_processing(&db, None, stale_duration).await })
            .await
    }
}

#[async_trait]
impl OAuthStore for MongoStore {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError> {
        let db = self.db.clone();
        let provider_id = provider_id.to_owned();
        let provider_user_id = provider_user_id.to_owned();
        bounded(async move { oauth::get_account(&db, None, &provider_id, &provider_user_id).await })
            .await
    }

    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        let db = self.db.clone();
        bounded(async move { oauth::list_accounts_for_user(&db, None, user_id).await }).await
    }

    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError> {
        let db = self.db.clone();
        let provider_id = provider_id.to_owned();
        let provider_user_id = provider_user_id.to_owned();
        let email = email.to_owned();
        bounded(async move {
            oauth::link_account(&db, None, user_id, &provider_id, &provider_user_id, &email).await
        })
        .await
    }

    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError> {
        let db = self.db.clone();
        let provider_id = provider_id.to_owned();
        bounded(async move { oauth::unlink_account(&db, None, user_id, &provider_id).await }).await
    }
}

#[async_trait]
impl TotpStore for MongoStore {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::get_secret(&db, None, user_id).await }).await
    }

    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError> {
        let db = self.db.clone();
        let encrypted_secret = encrypted_secret.to_vec();
        bounded(async move {
            totp::upsert_secret(&db, None, user_id, &encrypted_secret, backup_codes).await
        })
        .await
    }

    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::enable_totp(&db, None, user_id).await }).await
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::disable_totp(&db, None, user_id).await }).await
    }

    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        let db = self.db.clone();
        let code_hash = code_hash.to_vec();
        bounded(async move { totp::record_used_code(&db, None, user_id, &code_hash).await }).await
    }

    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        let db = self.db.clone();
        let code_hash = code_hash.to_vec();
        bounded(async move { totp::is_code_used(&db, None, user_id, &code_hash).await }).await
    }

    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        let credential_hash = credential_hash.to_owned();
        bounded(async move {
            totp::create_two_factor_token(
                &db,
                None,
                user_id,
                &token_hash,
                &credential_hash,
                expires_at,
            )
            .await
        })
        .await
    }

    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move { totp::consume_two_factor_token(&db, None, &token_hash).await }).await
    }

    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::delete_two_factor_tokens_for_user(&db, None, user_id).await })
            .await
    }

    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::prune_expired_two_factor_tokens(&db, None).await }).await
    }

    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::prune_used_codes(&db, None, max_age).await }).await
    }

    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError> {
        let db = self.db.clone();
        bounded(async move { totp::is_totp_enabled_locked(&db, None, user_id).await }).await
    }

    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError> {
        let db = self.db.clone();
        let encrypted_secret = encrypted_secret.to_vec();
        bounded(async move {
            totp::activate_pending_secret(&db, None, user_id, &encrypted_secret).await
        })
        .await
    }

    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError> {
        let db = self.db.clone();
        let matched_hash = matched_hash.to_owned();
        bounded(async move { totp::consume_backup_code(&db, None, user_id, &matched_hash).await })
            .await
    }

    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move { totp::delete_secret_and_used_codes(&db, None, user_id).await }).await
    }

    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        let db = self.db.clone();
        let code_hash = code_hash.to_vec();
        bounded(async move {
            totp::record_used_code_guarded(
                &db,
                None,
                user_id,
                &code_hash,
                used_at,
                window_end,
                prune_cutoff,
            )
            .await
        })
        .await
    }

    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        let db = self.db.clone();
        let token_hash = token_hash.to_vec();
        bounded(async move { totp::peek_two_factor_token(&db, None, &token_hash).await }).await
    }
}

#[async_trait]
impl SharedStateStore for MongoStore {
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
        let db = self.db.clone();
        let clock = self.shared_test_clock.clone();
        let key = key.to_owned();
        bounded(async move {
            shared::record_rate_hit(
                &db,
                &clock,
                &key,
                window,
                max_attempts,
                cooldown,
                max_entries,
            )
            .await
        })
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
        let db = self.db.clone();
        let clock = self.shared_test_clock.clone();
        let first_key = first_key.to_owned();
        let second_key = second_key.to_owned();
        bounded(async move {
            shared::record_rate_hits_dual(
                &db,
                &clock,
                &first_key,
                first,
                &second_key,
                second,
                max_entries,
            )
            .await
        })
        .await
    }

    async fn pop_rate_attempt(&self, key: &str, window: Duration) -> Result<(), AppError> {
        let db = self.db.clone();
        let clock = self.shared_test_clock.clone();
        let key = key.to_owned();
        bounded(async move { shared::pop_rate_attempt(&db, &clock, &key, window).await }).await
    }

    async fn reset_rate_key(&self, key: &str) -> Result<(), AppError> {
        let db = self.db.clone();
        let key = key.to_owned();
        bounded(async move { shared::reset_rate_key(&db, &key).await }).await
    }

    async fn remaining_cooldown(&self, key: &str) -> Result<Option<u64>, AppError> {
        let db = self.db.clone();
        let clock = self.shared_test_clock.clone();
        let key = key.to_owned();
        bounded(async move { shared::remaining_cooldown(&db, &clock, &key).await }).await
    }

    async fn prune_expired(&self) -> Result<u64, AppError> {
        let db = self.db.clone();
        let clock = self.shared_test_clock.clone();
        bounded(async move { shared::prune_expired(&db, &clock).await }).await
    }

    async fn claim_oauth_state(
        &self,
        token_hash: [u8; 32],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        let db = self.db.clone();
        bounded(async move { shared::claim_oauth_state(&db, token_hash, expires_at).await }).await
    }
}

#[async_trait]
impl DatabaseStore for MongoStore {
    fn backend(&self) -> DatabaseBackend {
        DatabaseBackend::Mongodb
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
        let this = self.clone();
        bounded_with(crate::db::DEFAULT_ACQUIRE_TIMEOUT, async move {
            if !this.is_replica_set {
                if !this.allow_non_transactional_standalone {
                    return Err(AppError::TransactionNotSupported);
                }
                return Ok(Box::new(MongoTx::standalone(this.db.clone())) as Box<dyn StoreTx>);
            }

            let mut session = this.client.start_session().await.map_err(AppError::from)?;
            session.start_transaction().await.map_err(AppError::from)?;
            Ok(Box::new(MongoTx::session(this.db.clone(), session)) as Box<dyn StoreTx>)
        })
        .await
    }

    async fn ping(&self) -> Result<(), AppError> {
        let db = self.db.clone();
        bounded(async move {
            db.run_command(doc! { "ping": 1 })
                .await
                .map_err(AppError::from)?;
            Ok(())
        })
        .await
    }
}

// ─── MongoTx Transaction Wrapper ────────────────────────────────────────────

/// Transaction boundary wrapper for MongoDB.
pub struct MongoTx {
    db: Database,
    session: Option<Arc<Mutex<mongodb::ClientSession>>>,
    active: Arc<AtomicBool>,
    /// Same per-operation budget as [`MongoStore`]; a transaction body must not escape it.
    operation_budget: Duration,
}

impl MongoTx {
    /// Creates a replica-set backed transactional session.
    pub fn session(db: Database, session: mongodb::ClientSession) -> Self {
        Self {
            db,
            session: Some(Arc::new(Mutex::new(session))),
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: crate::db::DEFAULT_ACQUIRE_TIMEOUT,
        }
    }

    /// Creates an opt-in non-transactional standalone pseudo-transaction.
    pub fn standalone(db: Database) -> Self {
        Self {
            db,
            session: None,
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: crate::db::DEFAULT_ACQUIRE_TIMEOUT,
        }
    }

    #[cfg(test)]
    fn with_operation_budget(mut self, budget: Duration) -> Self {
        self.operation_budget = budget;
        self
    }

    /// Reject a multi-step security workflow on the standalone
    /// pseudo-transaction, where a rollback restores nothing and an early
    /// write would persist even though a later check rejects the workflow.
    fn require_transactional(&self) -> Result<(), AppError> {
        if self.session.is_none() {
            return Err(AppError::TransactionNotSupported);
        }
        Ok(())
    }
}

impl Drop for MongoTx {
    fn drop(&mut self) {
        if !self.active.swap(false, Ordering::SeqCst) {
            return;
        }
        let Some(session) = self.session.take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let mut guard = session.lock().await;
            let _ = guard.abort_transaction().await;
        });
    }
}

#[async_trait]
impl UserStore for MongoTx {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let email = email.to_owned();
        let password_hash = password_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::create_user(&db, Some(&mut *guard), &email, &password_hash).await
                }
                None => auth::create_user(&db, None, &email, &password_hash).await,
            }
        })
        .await
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::get_user_by_id(&db, Some(&mut *guard), id).await
                }
                None => auth::get_user_by_id(&db, None, id).await,
            }
        })
        .await
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let email = email.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::get_user_by_email(&db, Some(&mut *guard), &email).await
                }
                None => auth::get_user_by_email(&db, None, &email).await,
            }
        })
        .await
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::set_email_verified(&db, Some(&mut *guard), user_id, verified).await
                }
                None => auth::set_email_verified(&db, None, user_id, verified).await,
            }
        })
        .await
    }

    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let new_hash = new_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::update_password_hash(&db, Some(&mut *guard), user_id, &new_hash).await
                }
                None => auth::update_password_hash(&db, None, user_id, &new_hash).await,
            }
        })
        .await
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::delete_user(&db, Some(&mut *guard), user_id).await
                }
                None => auth::delete_user(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn get_password_hash_locked(&self, user_id: Uuid) -> Result<Option<String>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::get_password_hash_locked(&db, Some(&mut *guard), user_id).await
                }
                None => auth::get_password_hash_locked(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn get_email_verified_locked(&self, user_id: Uuid) -> Result<Option<bool>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::get_email_verified_locked(&db, Some(&mut *guard), user_id).await
                }
                None => auth::get_email_verified_locked(&db, None, user_id).await,
            }
        })
        .await
    }
}

#[async_trait]
impl SessionStore for MongoTx {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // The per-user cap check and this insert are only serialized by a
        // real transaction; standalone would mint past the cap.
        self.require_transactional()?;
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_owned();
        let session_type = session_type.to_owned();
        let csrf_token = csrf_token.map(str::to_owned);
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::create_session(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &token_hash,
                        &session_type,
                        csrf_token.as_deref(),
                        absolute_expires_at,
                    )
                    .await
                }
                None => {
                    session::create_session(
                        &db,
                        None,
                        user_id,
                        &token_hash,
                        &session_type,
                        csrf_token.as_deref(),
                        absolute_expires_at,
                    )
                    .await
                }
            }
        })
        .await
    }

    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::get_session_by_token_hash(&db, Some(&mut *guard), &token_hash).await
                }
                None => session::get_session_by_token_hash(&db, None, &token_hash).await,
            }
        })
        .await
    }

    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::touch_session(&db, Some(&mut *guard), session_id, last_active_at).await
                }
                None => session::touch_session(&db, None, session_id, last_active_at).await,
            }
        })
        .await
    }

    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let new_token_hash = new_token_hash.to_owned();
        let new_csrf_token = new_csrf_token.map(str::to_owned);
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::rotate_session(
                        &db,
                        Some(&mut *guard),
                        session_id,
                        &new_token_hash,
                        new_csrf_token.as_deref(),
                        last_active_at,
                    )
                    .await
                }
                None => {
                    session::rotate_session(
                        &db,
                        None,
                        session_id,
                        &new_token_hash,
                        new_csrf_token.as_deref(),
                        last_active_at,
                    )
                    .await
                }
            }
        })
        .await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // Checked consume: rotation and cap eviction must fail when the row
        // is already gone, and standalone rejects before deleting anything
        // because no rollback could restore a deleted session.
        self.require_transactional()?;
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            let deleted = match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::delete_session(&db, Some(&mut *guard), session_id).await?
                }
                None => session::delete_session(&db, None, session_id).await?,
            };
            if deleted == 0 {
                return Err(AppError::SessionNotFound);
            }
            Ok(())
        })
        .await
    }

    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::delete_by_token_hash(&db, Some(&mut *guard), &token_hash).await
                }
                None => session::delete_by_token_hash(&db, None, &token_hash).await,
            }
        })
        .await
    }

    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::delete_user_sessions(&db, Some(&mut *guard), user_id).await
                }
                None => session::delete_user_sessions(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::list_user_sessions(&db, Some(&mut *guard), user_id).await
                }
                None => session::list_user_sessions(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::delete_expired_sessions(&db, Some(&mut *guard)).await
                }
                None => session::delete_expired_sessions(&db, None).await,
            }
        })
        .await
    }

    async fn get_session_locked(
        &self,
        token_hash: &str,
        user_id: Uuid,
    ) -> Result<Option<Session>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    session::get_session_locked(&db, Some(&mut *guard), &token_hash, user_id).await
                }
                None => session::get_session_locked(&db, None, &token_hash, user_id).await,
            }
        })
        .await
    }
}

#[async_trait]
impl TokenStore for MongoTx {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::create_verification_token(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &token_hash,
                        expires_at,
                    )
                    .await
                }
                None => {
                    auth::create_verification_token(&db, None, user_id, &token_hash, expires_at)
                        .await
                }
            }
        })
        .await
    }

    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::consume_verification_token(&db, Some(&mut *guard), &token_hash).await
                }
                None => auth::consume_verification_token(&db, None, &token_hash).await,
            }
        })
        .await
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::create_password_reset_token(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &token_hash,
                        expires_at,
                    )
                    .await
                }
                None => {
                    auth::create_password_reset_token(&db, None, user_id, &token_hash, expires_at)
                        .await
                }
            }
        })
        .await
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::consume_password_reset_token(&db, Some(&mut *guard), &token_hash).await
                }
                None => auth::consume_password_reset_token(&db, None, &token_hash).await,
            }
        })
        .await
    }

    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::delete_user_password_reset_tokens(&db, Some(&mut *guard), user_id).await
                }
                None => auth::delete_user_password_reset_tokens(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::delete_verification_tokens_for_user(&db, Some(&mut *guard), user_id).await
                }
                None => auth::delete_verification_tokens_for_user(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    auth::delete_expired_verification_tokens(&db, Some(&mut *guard)).await
                }
                None => auth::delete_expired_verification_tokens(&db, None).await,
            }
        })
        .await
    }

    async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // The `idx_password_reset_tokens_ttl` TTL index reaps expired tokens.
        Ok(0)
    }
}

#[async_trait]
impl OutboxStore for MongoTx {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let recipient = recipient.to_owned();
        let email_type = email_type.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::insert_outbox(&db, Some(&mut *guard), &recipient, &email_type, payload)
                        .await
                }
                None => outbox::insert_outbox(&db, None, &recipient, &email_type, payload).await,
            }
        })
        .await
    }

    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        outbox::claim_pending_outbox(
            &self.db,
            self.session.clone(),
            batch_size,
            lock_duration,
            self.operation_budget,
        )
        .await
    }

    async fn mark_outbox_sent(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
    ) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::mark_outbox_sent(&db, Some(&mut *guard), id, lease_deadline).await
                }
                None => outbox::mark_outbox_sent(&db, None, id, lease_deadline).await,
            }
        })
        .await
    }

    async fn record_outbox_retry(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let error_log = error_log.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::record_outbox_retry(
                        &db,
                        Some(&mut *guard),
                        id,
                        lease_deadline,
                        retry_count,
                        next_retry_at,
                        &error_log,
                    )
                    .await
                }
                None => {
                    outbox::record_outbox_retry(
                        &db,
                        None,
                        id,
                        lease_deadline,
                        retry_count,
                        next_retry_at,
                        &error_log,
                    )
                    .await
                }
            }
        })
        .await
    }

    async fn mark_outbox_failed(
        &self,
        id: Uuid,
        lease_deadline: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let error_log = error_log.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::mark_outbox_failed(
                        &db,
                        Some(&mut *guard),
                        id,
                        lease_deadline,
                        &error_log,
                    )
                    .await
                }
                None => outbox::mark_outbox_failed(&db, None, id, lease_deadline, &error_log).await,
            }
        })
        .await
    }

    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::cleanup_sent_outbox(&db, Some(&mut *guard), retention_duration).await
                }
                None => outbox::cleanup_sent_outbox(&db, None, retention_duration).await,
            }
        })
        .await
    }

    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::cleanup_failed_outbox(&db, Some(&mut *guard), retention_duration).await
                }
                None => outbox::cleanup_failed_outbox(&db, None, retention_duration).await,
            }
        })
        .await
    }

    async fn recover_stale_processing(&self, stale_duration: Duration) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    outbox::recover_stale_processing(&db, Some(&mut *guard), stale_duration).await
                }
                None => outbox::recover_stale_processing(&db, None, stale_duration).await,
            }
        })
        .await
    }
}

#[async_trait]
impl OAuthStore for MongoTx {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let provider_id = provider_id.to_owned();
        let provider_user_id = provider_user_id.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    oauth::get_account(&db, Some(&mut *guard), &provider_id, &provider_user_id)
                        .await
                }
                None => oauth::get_account(&db, None, &provider_id, &provider_user_id).await,
            }
        })
        .await
    }

    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    oauth::list_accounts_for_user(&db, Some(&mut *guard), user_id).await
                }
                None => oauth::list_accounts_for_user(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let provider_id = provider_id.to_owned();
        let provider_user_id = provider_user_id.to_owned();
        let email = email.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    oauth::link_account(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &provider_id,
                        &provider_user_id,
                        &email,
                    )
                    .await
                }
                None => {
                    oauth::link_account(&db, None, user_id, &provider_id, &provider_user_id, &email)
                        .await
                }
            }
        })
        .await
    }

    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let provider_id = provider_id.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    oauth::unlink_account(&db, Some(&mut *guard), user_id, &provider_id).await
                }
                None => oauth::unlink_account(&db, None, user_id, &provider_id).await,
            }
        })
        .await
    }
}

#[async_trait]
impl TotpStore for MongoTx {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::get_secret(&db, Some(&mut *guard), user_id).await
                }
                None => totp::get_secret(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let encrypted_secret = encrypted_secret.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::upsert_secret(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &encrypted_secret,
                        backup_codes,
                    )
                    .await
                }
                None => {
                    totp::upsert_secret(&db, None, user_id, &encrypted_secret, backup_codes).await
                }
            }
        })
        .await
    }

    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::enable_totp(&db, Some(&mut *guard), user_id).await
                }
                None => totp::enable_totp(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::disable_totp(&db, Some(&mut *guard), user_id).await
                }
                None => totp::disable_totp(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let code_hash = code_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::record_used_code(&db, Some(&mut *guard), user_id, &code_hash).await
                }
                None => totp::record_used_code(&db, None, user_id, &code_hash).await,
            }
        })
        .await
    }

    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let code_hash = code_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::is_code_used(&db, Some(&mut *guard), user_id, &code_hash).await
                }
                None => totp::is_code_used(&db, None, user_id, &code_hash).await,
            }
        })
        .await
    }

    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        let credential_hash = credential_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::create_two_factor_token(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &token_hash,
                        &credential_hash,
                        expires_at,
                    )
                    .await
                }
                None => {
                    totp::create_two_factor_token(
                        &db,
                        None,
                        user_id,
                        &token_hash,
                        &credential_hash,
                        expires_at,
                    )
                    .await
                }
            }
        })
        .await
    }

    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::consume_two_factor_token(&db, Some(&mut *guard), &token_hash).await
                }
                None => totp::consume_two_factor_token(&db, None, &token_hash).await,
            }
        })
        .await
    }

    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::delete_two_factor_tokens_for_user(&db, Some(&mut *guard), user_id).await
                }
                None => totp::delete_two_factor_tokens_for_user(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::prune_expired_two_factor_tokens(&db, Some(&mut *guard)).await
                }
                None => totp::prune_expired_two_factor_tokens(&db, None).await,
            }
        })
        .await
    }

    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::prune_used_codes(&db, Some(&mut *guard), max_age).await
                }
                None => totp::prune_used_codes(&db, None, max_age).await,
            }
        })
        .await
    }

    async fn is_totp_enabled_locked(&self, user_id: Uuid) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::is_totp_enabled_locked(&db, Some(&mut *guard), user_id).await
                }
                None => totp::is_totp_enabled_locked(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn activate_pending_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
    ) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let encrypted_secret = encrypted_secret.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::activate_pending_secret(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &encrypted_secret,
                    )
                    .await
                }
                None => totp::activate_pending_secret(&db, None, user_id, &encrypted_secret).await,
            }
        })
        .await
    }

    async fn consume_backup_code(
        &self,
        user_id: Uuid,
        matched_hash: &str,
    ) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // Spending a backup code must commit together with the session it
        // mints; standalone would burn the code even when issuance fails.
        self.require_transactional()?;
        let db = self.db.clone();
        let session = self.session.clone();
        let matched_hash = matched_hash.to_owned();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::consume_backup_code(&db, Some(&mut *guard), user_id, &matched_hash).await
                }
                None => totp::consume_backup_code(&db, None, user_id, &matched_hash).await,
            }
        })
        .await
    }

    async fn delete_secret_and_used_codes(&self, user_id: Uuid) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // Credential-protected disable deletes first and re-checks the
        // credential after; without a real transaction a stale proof would
        // still strip the factor. Reject before any mutation.
        self.require_transactional()?;
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::delete_secret_and_used_codes(&db, Some(&mut *guard), user_id).await
                }
                None => totp::delete_secret_and_used_codes(&db, None, user_id).await,
            }
        })
        .await
    }

    async fn record_used_code_guarded(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        used_at: DateTime<Utc>,
        window_end: DateTime<Utc>,
        prune_cutoff: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        // Recording the use must commit together with the redemption it
        // authorizes; standalone would burn the code on a failed issuance.
        self.require_transactional()?;
        let db = self.db.clone();
        let session = self.session.clone();
        let code_hash = code_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::record_used_code_guarded(
                        &db,
                        Some(&mut *guard),
                        user_id,
                        &code_hash,
                        used_at,
                        window_end,
                        prune_cutoff,
                    )
                    .await
                }
                None => {
                    totp::record_used_code_guarded(
                        &db,
                        None,
                        user_id,
                        &code_hash,
                        used_at,
                        window_end,
                        prune_cutoff,
                    )
                    .await
                }
            }
        })
        .await
    }

    async fn peek_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        let token_hash = token_hash.to_vec();
        bounded_with(self.operation_budget, async move {
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    totp::peek_two_factor_token(&db, Some(&mut *guard), &token_hash).await
                }
                None => totp::peek_two_factor_token(&db, None, &token_hash).await,
            }
        })
        .await
    }
}

#[async_trait]
impl StoreTx for MongoTx {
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
        self.session.is_some()
    }

    async fn lock_totp_user(&mut self, user_id: Uuid) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        let session = self.session.clone();
        bounded_with(self.operation_budget, async move {
            let coll = db.collection::<bson::Document>(indexes::USERS_COLLECTION);
            let filter = doc! { "_id": bson::Uuid::from(user_id) };
            // Bump the user fence: concurrent mints write this document, so one
            // aborts with a retryable write conflict instead of both committing.
            let update = doc! { "$inc": { "version": 1 } };
            match session.as_ref() {
                Some(s) => {
                    let mut guard = s.lock().await;
                    coll.update_one(filter, update).session(&mut *guard).await
                }
                // Standalone pseudo-transaction: the bump is atomic but not held,
                // so it cannot serialize the rest of the body.
                None => coll.update_one(filter, update).await,
            }
            .map_err(AppError::from)?;
            Ok(())
        })
        .await
    }

    async fn now(&mut self) -> Result<DateTime<Utc>, AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let db = self.db.clone();
        bounded_with(self.operation_budget, async move { server_now(&db).await }).await
    }

    async fn commit(mut self: Box<Self>) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let budget = self.operation_budget;
        let Some(session) = self.session.clone() else {
            self.active.store(false, Ordering::SeqCst);
            return Ok(());
        };
        let active = Arc::clone(&self.active);
        let result = bounded_with(budget, async move {
            if !active.load(Ordering::SeqCst) {
                return Err(AppError::Internal);
            }
            let mut guard = session.lock().await;
            guard.commit_transaction().await.map_err(AppError::from)
        })
        .await;

        if result.is_ok() {
            self.active.store(false, Ordering::SeqCst);
            let _ = self.session.take();
        }
        result
    }

    async fn rollback(mut self: Box<Self>) -> Result<(), AppError> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(AppError::Internal);
        }
        let budget = self.operation_budget;
        let Some(session) = self.session.clone() else {
            self.active.store(false, Ordering::SeqCst);
            return Ok(());
        };
        let result = bounded_with(budget, async move {
            let mut guard = session.lock().await;
            guard.abort_transaction().await.map_err(AppError::from)
        })
        .await;

        if result.is_ok() {
            self.active.store(false, Ordering::SeqCst);
            let _ = self.session.take();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mongo_tx_drop_standalone_does_not_panic() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let store = MongoStore::new(client, "test_db", false, true);
        let tx = store.begin().await.unwrap();
        drop(tx);
    }

    #[tokio::test]
    async fn test_standalone_fails_closed_by_default() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let store = MongoStore::new(client, "test_db", false, false);
        assert!(!store.is_replica_set());
        assert!(!store.allow_non_transactional_standalone());

        let begin_res = store.begin().await;
        assert!(matches!(begin_res, Err(AppError::TransactionNotSupported)));
    }

    #[tokio::test]
    async fn test_standalone_opt_in_allows_pseudo_transaction() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let store = MongoStore::new(client, "test_db", false, true);
        assert!(!store.is_replica_set());
        assert!(store.allow_non_transactional_standalone());

        let begin_res = store.begin().await;
        assert!(begin_res.is_ok());
        let tx = begin_res.unwrap();
        assert!(!tx.is_transactional());
        assert!(tx.commit().await.is_ok());
    }

    #[tokio::test]
    async fn bounded_operation_passes_the_inner_result() {
        let result: Result<u8, AppError> =
            bounded_with(Duration::from_secs(1), async { Ok(7) }).await;
        assert_eq!(result.expect("inner value"), 7);

        let failure: Result<u8, AppError> =
            bounded_with(Duration::from_secs(1), async { Err(AppError::NotFound) }).await;
        assert!(matches!(failure, Err(AppError::NotFound)));
    }

    #[tokio::test]
    async fn bounded_operation_maps_elapsed_budget_to_database_unavailable() {
        let result: Result<(), AppError> =
            bounded_with(Duration::from_millis(5), std::future::pending()).await;
        assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
    }

    // A listener that accepts the TCP handshake but never answers the driver's `hello`,
    // so the operation pends past any budget instead of failing fast.
    #[tokio::test]
    async fn transaction_operation_uses_the_transaction_budget() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("silent listener");
        let url = format!(
            "mongodb://{}",
            listener.local_addr().expect("listener address")
        );
        let client = Client::with_uri_str(&url).await.expect("lazy client");
        let tx = MongoTx::standalone(client.database("test_db"))
            .with_operation_budget(Duration::from_millis(5));

        match tx.get_user_by_id(Uuid::new_v4()).await {
            Err(AppError::DatabaseUnavailable(err)) => assert!(
                err.message.contains("5ms budget"),
                "transaction body must use its budget, got: {}",
                err.message
            ),
            other => panic!("expected the transaction budget to elapse, got {other:?}"),
        }

        drop(listener);
    }

    // The lock must reach the database: a no-op would return Ok before the budget.
    #[tokio::test]
    async fn lock_totp_user_issues_a_fenced_write() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("silent listener");
        let url = format!(
            "mongodb://{}",
            listener.local_addr().expect("listener address")
        );
        let client = Client::with_uri_str(&url).await.expect("lazy client");
        let driver_session = client.start_session().await.expect("lazy session");
        let mut tx = MongoTx {
            db: client.database("test_db"),
            session: Some(Arc::new(Mutex::new(driver_session))),
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: Duration::from_millis(5),
        };

        match tx.lock_totp_user(Uuid::new_v4()).await {
            Err(AppError::DatabaseUnavailable(err)) => assert!(
                err.message.contains("5ms budget"),
                "lock must use the transaction budget, got: {}",
                err.message
            ),
            other => panic!("expected the lock write to reach the driver, got {other:?}"),
        }

        drop(listener);
    }

    // The budget bounds the caller's wait only: the operation itself must keep running, because
    // a driver future dropped mid-await leaves session and transaction state inconsistent.
    #[tokio::test]
    async fn bounded_operation_never_drops_an_unfinished_future() {
        struct Alive(Arc<AtomicBool>);

        impl Drop for Alive {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }

        let alive = Arc::new(AtomicBool::new(true));
        let inner = Arc::clone(&alive);
        let result: Result<(), AppError> = bounded_with(Duration::from_millis(5), async move {
            let _alive = Alive(inner);
            std::future::pending::<Result<(), AppError>>().await
        })
        .await;

        assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
        assert!(
            alive.load(Ordering::SeqCst),
            "a bounded operation must be driven to completion, not dropped when its budget elapses"
        );
    }

    #[tokio::test]
    async fn transaction_body_timeout_keeps_the_pinned_session() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("silent listener");
        let url = format!(
            "mongodb://{}",
            listener.local_addr().expect("listener address")
        );
        let client = Client::with_uri_str(&url).await.expect("lazy client");
        let driver_session = client.start_session().await.expect("lazy session");
        let session = Arc::new(Mutex::new(driver_session));

        let tx = MongoTx {
            db: client.database("test_db"),
            session: Some(Arc::clone(&session)),
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: Duration::from_millis(5),
        };

        let result = tx.get_user_by_id(Uuid::new_v4()).await;
        assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
        assert_eq!(
            Arc::strong_count(&session),
            3,
            "the timed-out body must keep its own session reference alive"
        );
        assert!(
            session.try_lock().is_err(),
            "the driver future must still own the session instead of being dropped mid-await"
        );

        drop(listener);
    }

    #[tokio::test]
    async fn timed_out_rollback_finishes_and_runs_the_drop_fallback() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let mut session = client.start_session().await.unwrap();
        session.start_transaction().await.unwrap();
        let session = Arc::new(Mutex::new(session));
        // Hold the session lock so the abort cannot start before its budget elapses.
        let guard = session.lock().await;

        let tx = MongoTx {
            db: client.database("test_db"),
            session: Some(Arc::clone(&session)),
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: Duration::from_millis(5),
        };
        let result = Box::new(tx).rollback().await;
        assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
        // The detached abort and the Drop fallback each hold the session until it is free.
        assert_eq!(Arc::strong_count(&session), 3);

        drop(guard);
        for _ in 0..100 {
            if Arc::strong_count(&session) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "both the detached abort and the Drop fallback must complete"
        );
    }

    #[tokio::test]
    async fn timed_out_commit_finishes_and_runs_the_drop_fallback() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let mut session = client.start_session().await.unwrap();
        session.start_transaction().await.unwrap();
        let session = Arc::new(Mutex::new(session));
        let guard = session.lock().await;

        let tx = MongoTx {
            db: client.database("test_db"),
            session: Some(Arc::clone(&session)),
            active: Arc::new(AtomicBool::new(true)),
            operation_budget: Duration::from_millis(5),
        };
        let result = Box::new(tx).commit().await;
        assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
        assert_eq!(Arc::strong_count(&session), 3);

        drop(guard);
        for _ in 0..100 {
            if Arc::strong_count(&session) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "both the detached commit and the Drop abort must complete"
        );
    }

    #[tokio::test]
    async fn standalone_tx_rejects_security_workflows_before_mutation() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let tx = MongoTx::standalone(client.database("test_db"));
        let user_id = Uuid::new_v4();

        // Session issuance needs the cap check serialized by a transaction.
        assert!(matches!(
            tx.create_session(
                user_id,
                "hash",
                "cookie",
                None,
                Utc::now() + chrono::Duration::hours(1),
            )
            .await,
            Err(AppError::TransactionNotSupported)
        ));
        // Rotation deletes before inserting; standalone must reject first.
        assert!(matches!(
            tx.delete_session(Uuid::new_v4()).await,
            Err(AppError::TransactionNotSupported)
        ));
        // Spending a backup code must commit with the session it mints.
        assert!(matches!(
            tx.consume_backup_code(user_id, "hash").await,
            Err(AppError::TransactionNotSupported)
        ));
        // Recording a code use must commit with its redemption.
        assert!(matches!(
            tx.record_used_code_guarded(
                user_id,
                &[1u8; 32],
                Utc::now(),
                Utc::now() + chrono::Duration::seconds(30),
                Utc::now() - chrono::Duration::hours(1),
            )
            .await,
            Err(AppError::TransactionNotSupported)
        ));
        // Credential-protected disable deletes before re-checking.
        assert!(matches!(
            tx.delete_secret_and_used_codes(user_id).await,
            Err(AppError::TransactionNotSupported)
        ));
    }

    #[tokio::test]
    async fn standalone_mint_rejects_before_replacing_the_challenge() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let store = Arc::new(MongoStore::new(client, "test_db", false, true));
        let config = Arc::new(Config::default());
        let auth_config = Arc::new(config.auth.clone());
        let service = crate::totp::service::TotpService::new(store, config, auth_config);

        // The delete would commit before the insert could fail, so the mint must
        // refuse before touching the prior challenge.
        let result = service
            .generate_two_factor_token(Uuid::new_v4(), "phc-string")
            .await;
        assert!(matches!(result, Err(AppError::TransactionNotSupported)));
    }

    #[tokio::test]
    async fn standalone_rollback_completes_without_a_session() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        let tx = MongoTx::standalone(client.database("test_db"));

        Box::new(tx)
            .rollback()
            .await
            .expect("pseudo-transaction rollback");
    }

    #[test]
    fn hello_local_time_parsing() {
        use chrono::TimeZone;
        let stamp = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let reply = doc! { "localTime": bson::DateTime::from_chrono(stamp) };
        assert_eq!(parse_hello_local_time(&reply).expect("parse"), stamp);
        assert!(matches!(
            parse_hello_local_time(&doc! {}),
            Err(AppError::Internal)
        ));
        assert!(matches!(
            parse_hello_local_time(&doc! { "localTime": "soon" }),
            Err(AppError::Internal)
        ));
    }
}
