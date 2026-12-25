//! Connection-pool bootstrap and the schema it owns.
//!
//! Migrations are embedded at compile time (`sqlx::migrate!`) and applied by both pool
//! initialisers, so the default startup path always runs them. The tree is forward-only: there
//! are no down migrations and no rollback tooling. Concurrent instances serialise through
//! PostgreSQL's advisory lock or MySQL's `GET_LOCK`.
//!
//! `PostgresStore::new` and `MySqlStore::new` wrap a pool the caller already built and run no
//! migrations; a caller on that path owns schema creation.
//!
//! The schema was rewritten before release, so a database created by an earlier revision records
//! migration versions that no longer exist and sqlx fails closed. Drop that database — there is
//! no upgrade path.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use std::time::Duration;

#[cfg(feature = "mysql")]
use sqlx::{MySqlPool, mysql::MySqlPoolOptions};
#[cfg(feature = "postgres")]
use sqlx::{PgPool, postgres::PgPoolOptions};
#[cfg(any(feature = "postgres", feature = "mysql"))]
use tracing::{error, info, warn};

#[cfg(any(feature = "postgres", feature = "mysql"))]
use crate::config::Config;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::error::AppError;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use crate::error::ConfigError;

pub mod models;
#[cfg(feature = "postgres")]
pub mod outbox;
pub mod store;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "mysql")]
pub mod mysql;

#[cfg(feature = "mongodb")]
pub mod mongo;

pub use crate::error::DbError;
pub use store::{
    DatabaseStore, DualRateHitOutcome, OAuthStore, OutboxStore, RateHitOutcome, RateHitRejection,
    RateHitSpec, SessionStore, SharedStateStore, StoreTx, TokenStore, TotpStore, UserStore,
};

#[cfg(any(test, feature = "test-utils"))]
pub use store::InMemorySharedStateStore;

#[cfg(feature = "postgres")]
pub use postgres::PostgresStore;

#[cfg(feature = "mysql")]
pub use mysql::MySqlStore;

#[cfg(feature = "mongodb")]
pub use mongo::MongoStore;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(1800);
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const DEFAULT_MAX_RETRIES: u32 = 2;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(50);

/// Total attempts for a transaction body retried on transient write conflicts
/// or SQL deadlocks: 1 initial + 2 retries, mirroring `DEFAULT_MAX_RETRIES`.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
const WRITE_CONFLICT_MAX_ATTEMPTS: usize = 3;
/// First write-conflict/deadlock backoff, doubling per retry (50ms, then
/// 100ms, no jitter), mirroring `DEFAULT_INITIAL_BACKOFF`.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
const WRITE_CONFLICT_INITIAL_BACKOFF: Duration = Duration::from_millis(50);

/// Whether `err` is a transient conflict worth retrying: a MongoDB
/// `TransientTransactionError` (label + server code 112) or a SQL deadlock /
/// serialization failure classified by structured database error code only
/// (PostgreSQL SQLSTATE `40P01`/`40001`, MySQL codes `1213`/`1205`). Message
/// text is never inspected.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub(crate) fn is_transient_write_conflict(err: &AppError) -> bool {
    #[cfg(feature = "mongodb")]
    if is_mongo_transient_write_conflict(err) {
        return true;
    }
    #[cfg(any(feature = "postgres", feature = "mysql"))]
    if is_sql_deadlock(err) {
        return true;
    }
    let _ = err;
    false
}

#[cfg(feature = "mongodb")]
fn is_mongo_transient_write_conflict(err: &AppError) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    let AppError::Database(db_err) = err else {
        return false;
    };
    let Some(mongo_err) = db_err
        .source
        .as_deref()
        .and_then(|source| source.downcast_ref::<mongodb::error::Error>())
    else {
        return false;
    };
    if !mongo_err.contains_label(mongodb::error::TRANSIENT_TRANSACTION_ERROR) {
        return false;
    }
    match &*mongo_err.kind {
        ErrorKind::Command(command) => command.code == 112,
        ErrorKind::Write(WriteFailure::WriteConcernError(write_error)) => write_error.code == 112,
        _ => false,
    }
}

/// Classifies SQL deadlock/serialization failures by structured error code
/// only; message text is never inspected.
#[cfg(any(feature = "postgres", feature = "mysql"))]
fn is_sql_deadlock(err: &AppError) -> bool {
    let (AppError::Database(db_err) | AppError::DatabaseUnavailable(db_err)) = err else {
        return false;
    };
    let Some(sqlx_err) = db_err
        .source
        .as_deref()
        .and_then(|source| source.downcast_ref::<sqlx::Error>())
    else {
        return false;
    };
    let sqlx::Error::Database(db_err) = sqlx_err else {
        return false;
    };
    // PostgreSQL deadlock (`40P01`) and serialization failure (`40001`);
    // MySQL deadlock (`1213`) reports SQLSTATE `40001` too.
    if matches!(db_err.code().as_deref(), Some("40P01" | "40001")) {
        return true;
    }
    // MySQL lock-wait timeout (`1205`) has SQLSTATE `HY000`, so its numeric
    // code is required; `1213` is checked here as well for drivers without
    // SQLSTATE.
    #[cfg(feature = "mysql")]
    if db_err
        .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
        .is_some_and(|mysql_err| matches!(mysql_err.number(), 1213 | 1205))
    {
        return true;
    }
    false
}

/// Runs a whole transaction body (begin + work + commit) with bounded
/// retry on transient write conflicts and SQL deadlocks:
/// [`WRITE_CONFLICT_MAX_ATTEMPTS`] total attempts, 50ms then 100ms backoff.
/// Each attempt must begin a fresh transaction — a conflict-aborted
/// transaction cannot be reused, and the closure re-reads fenced state on
/// every attempt. Non-conflict errors return immediately; exhaustion returns
/// the last error unchanged (fail-closed, the shape the commit already
/// returned).
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub(crate) async fn with_write_conflict_retry<F, Fut, T>(mut attempt: F) -> Result<T, AppError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, AppError>>,
{
    let mut backoff = WRITE_CONFLICT_INITIAL_BACKOFF;
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        match attempt().await {
            Ok(value) => return Ok(value),
            Err(err)
                if attempts < WRITE_CONFLICT_MAX_ATTEMPTS && is_transient_write_conflict(&err) =>
            {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Configuration options for database connection pooling and connection acquisition.
#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbPoolOptions {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
    pub max_retries: u32,
    pub initial_backoff: Duration,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
impl Default for DbPoolOptions {
    fn default() -> Self {
        Self {
            max_connections: 25,
            min_connections: 2,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_MAX_LIFETIME),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
        }
    }
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
impl From<&Config> for DbPoolOptions {
    fn from(cfg: &Config) -> Self {
        Self {
            max_connections: cfg.max_connections,
            min_connections: cfg.min_connections,
            ..Default::default()
        }
    }
}

/// Initializes a PostgreSQL connection pool using options derived from [`Config`].
#[cfg(feature = "postgres")]
pub async fn init_pool(cfg: &Config) -> Result<PgPool, AppError> {
    let options = DbPoolOptions::from(cfg);
    init_pool_with_options(&cfg.database_url, options).await
}

/// Initializes a PostgreSQL connection pool with explicit [`DbPoolOptions`],
/// retrying on transient connection failures with exponential backoff and structured logging.
#[cfg(feature = "postgres")]
pub async fn init_pool_with_options(
    database_url: &str,
    options: DbPoolOptions,
) -> Result<PgPool, AppError> {
    if options.max_connections == 0 {
        return Err(AppError::Config(ConfigError::InvalidValue {
            field: "max_connections",
            reason: "must be greater than 0",
        }));
    }

    let pool_options = PgPoolOptions::new()
        .max_connections(options.max_connections)
        .min_connections(options.min_connections)
        .acquire_timeout(options.acquire_timeout)
        .idle_timeout(options.idle_timeout)
        .max_lifetime(options.max_lifetime);

    let mut attempts = 0;
    let mut backoff = options.initial_backoff;
    let pool = loop {
        attempts += 1;
        match pool_options.clone().connect(database_url).await {
            Ok(pool) => {
                info!(
                    op = "db_pool_connect",
                    max_connections = options.max_connections,
                    min_connections = options.min_connections,
                    attempts,
                    "database connection pool established"
                );
                break pool;
            }
            Err(e) => {
                let is_transient = matches!(
                    e,
                    sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Tls(_)
                );
                if is_transient && attempts <= options.max_retries {
                    warn!(
                        op = "db_pool_connect",
                        attempt = attempts,
                        max_retries = options.max_retries,
                        retry_after_ms = backoff.as_millis(),
                        err = %e,
                        "transient database connection failure; retrying with backoff"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(5));
                } else {
                    error!(
                        op = "db_pool_connect",
                        attempt = attempts,
                        err = %e,
                        is_transient,
                        "failed to connect to database"
                    );
                    return Err(match e {
                        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Tls(_) => {
                            AppError::DatabaseUnavailable(e.into())
                        }
                        other => AppError::Database(other.into()),
                    });
                }
            }
        }
    };

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| {
            error!(op = "db_migrate", err = %e, "database migration failed");
            AppError::from(e)
        })?;

    Ok(pool)
}

/// Initializes a MySQL connection pool using options derived from [`Config`].
#[cfg(feature = "mysql")]
pub async fn init_mysql_pool(cfg: &Config) -> Result<MySqlPool, AppError> {
    let options = DbPoolOptions::from(cfg);
    init_mysql_pool_with_options(&cfg.database_url, options).await
}

/// Initializes a MySQL connection pool with explicit [`DbPoolOptions`],
/// retrying on transient connection failures with exponential backoff and structured logging.
#[cfg(feature = "mysql")]
pub async fn init_mysql_pool_with_options(
    database_url: &str,
    options: DbPoolOptions,
) -> Result<MySqlPool, AppError> {
    if options.max_connections == 0 {
        return Err(AppError::Config(ConfigError::InvalidValue {
            field: "max_connections",
            reason: "must be greater than 0",
        }));
    }

    let pool_options = MySqlPoolOptions::new()
        .max_connections(options.max_connections)
        .min_connections(options.min_connections)
        .acquire_timeout(options.acquire_timeout)
        .idle_timeout(options.idle_timeout)
        .max_lifetime(options.max_lifetime)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET time_zone = '+00:00'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        });

    let mut attempts = 0;
    let mut backoff = options.initial_backoff;
    let pool = loop {
        attempts += 1;
        match pool_options.clone().connect(database_url).await {
            Ok(pool) => {
                info!(
                    op = "db_pool_connect",
                    backend = "mysql",
                    max_connections = options.max_connections,
                    min_connections = options.min_connections,
                    attempts,
                    "database connection pool established"
                );
                break pool;
            }
            Err(e) => {
                let is_transient = matches!(
                    e,
                    sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Tls(_)
                );
                if is_transient && attempts <= options.max_retries {
                    warn!(
                        op = "db_pool_connect",
                        backend = "mysql",
                        attempt = attempts,
                        max_retries = options.max_retries,
                        retry_after_ms = backoff.as_millis(),
                        err = %e,
                        "transient database connection failure; retrying with backoff"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(5));
                } else {
                    error!(
                        op = "db_pool_connect",
                        backend = "mysql",
                        attempt = attempts,
                        err = %e,
                        is_transient,
                        "failed to connect to database"
                    );
                    return Err(match e {
                        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Tls(_) => {
                            AppError::DatabaseUnavailable(e.into())
                        }
                        other => AppError::Database(other.into()),
                    });
                }
            }
        }
    };

    sqlx::migrate!("./migrations/mysql")
        .run(&pool)
        .await
        .map_err(|e| {
            error!(op = "db_migrate", backend = "mysql", err = %e, "database migration failed");
            AppError::from(e)
        })?;

    Ok(pool)
}

/// Serializes every lib test that can write `email_outbox`.
///
/// The claim is global, so any test that inserts, claims, resets, or purges rows must hold
/// it — including through a background writer it starts indirectly: a spawned outbox worker
/// runs `recover_stale_processing` and `cleanup_sent_outbox` against the shared schema. Tests
/// that never reach `email_outbox`, such as the session expiry tests, do not take it.
#[cfg(all(test, feature = "postgres"))]
pub(crate) static DB_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(all(test, any(feature = "postgres", feature = "mysql")))]
mod tests {
    use super::*;

    #[test]
    fn test_db_pool_options_defaults() {
        let opts = DbPoolOptions::default();
        assert_eq!(opts.max_connections, 25);
        assert_eq!(opts.min_connections, 2);
        assert_eq!(opts.acquire_timeout, DEFAULT_ACQUIRE_TIMEOUT);
        assert_eq!(opts.idle_timeout, Some(DEFAULT_IDLE_TIMEOUT));
        assert_eq!(opts.max_lifetime, Some(DEFAULT_MAX_LIFETIME));
        assert_eq!(opts.max_retries, DEFAULT_MAX_RETRIES);
        assert_eq!(opts.initial_backoff, DEFAULT_INITIAL_BACKOFF);
    }

    #[test]
    fn test_db_pool_options_from_config() {
        let cfg = Config {
            database_url: "postgres://localhost/test".into(),
            backend: crate::config::DatabaseBackend::Postgres,
            mongo: None,
            port: 3000,
            allowed_origins: vec![],
            allowed_methods: vec![],
            allowed_headers: vec![],
            max_connections: 50,
            min_connections: 10,
            base_url: "https://example.com".into(),
            email_dispatch_timeout: Duration::from_secs(5),
            async_email_dispatch: true,
            outbox_poll_interval: Duration::from_millis(50),
            outbox_batch_size: 50,
            outbox_max_retries: 5,
            outbox_initial_backoff: Duration::from_secs(1),
            outbox_max_backoff: Duration::from_secs(300),
            outbox_sent_retention: Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_SENT_RETENTION_SECS,
            ),
            session: crate::config::SessionConfig::default(),
            rate_limit: crate::config::RateLimitConfig::default(),
            oauth: crate::config::OAuthConfig::default(),
            totp: crate::config::TotpConfig::default(),
            auth: Default::default(),
            trust_proxy_hops: 0,
        };
        let opts = DbPoolOptions::from(&cfg);
        assert_eq!(opts.max_connections, 50);
        assert_eq!(opts.min_connections, 10);
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn init_pool_error_never_renders_db_password() {
        // Guard: connection failures must not echo the URL password.
        let options = DbPoolOptions {
            max_connections: 1,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(2),
            max_retries: 0,
            ..Default::default()
        };
        let err = init_pool_with_options("postgres://user:S3cret-pw@localhost:1/db", options)
            .await
            .unwrap_err();
        let rendered = format!("{err:?}");
        assert!(
            !rendered.contains("S3cret-pw"),
            "pool error leaked credentials: {rendered}"
        );
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn test_init_pool_with_options_zero_max_connections() {
        let options = DbPoolOptions {
            max_connections: 0,
            ..Default::default()
        };
        let err = init_pool_with_options("postgres://localhost/test", options)
            .await
            .unwrap_err();
        match err {
            AppError::Config(ConfigError::InvalidValue { field, reason }) => {
                assert_eq!(field, "max_connections");
                assert_eq!(reason, "must be greater than 0");
            }
            other => panic!("expected ConfigError::InvalidValue, got {:?}", other),
        }
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn init_mysql_pool_error_never_renders_db_password() {
        let options = DbPoolOptions {
            max_connections: 1,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(2),
            max_retries: 0,
            ..Default::default()
        };
        let err = init_mysql_pool_with_options("mysql://user:S3cret-pw@localhost:1/db", options)
            .await
            .unwrap_err();
        let rendered = format!("{err:?}");
        assert!(
            !rendered.contains("S3cret-pw"),
            "pool error leaked credentials: {rendered}"
        );
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn test_init_mysql_pool_with_options_zero_max_connections() {
        let options = DbPoolOptions {
            max_connections: 0,
            ..Default::default()
        };
        let err = init_mysql_pool_with_options("mysql://localhost/test", options)
            .await
            .unwrap_err();
        match err {
            AppError::Config(ConfigError::InvalidValue { field, reason }) => {
                assert_eq!(field, "max_connections");
                assert_eq!(reason, "must be greater than 0");
            }
            other => panic!("expected ConfigError::InvalidValue, got {:?}", other),
        }
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn mysql_pool_sets_session_time_zone_to_utc_offset() {
        dotenvy::dotenv().ok();
        let url = ["MYSQL_DATABASE_URL", "MYSQL_URL", "DATABASE_URL"]
            .iter()
            .find_map(|key| {
                std::env::var(key)
                    .ok()
                    .filter(|u| u.starts_with("mysql://"))
            });
        let Some(url) = url else {
            assert!(
                std::env::var_os("CI").is_none(),
                "MYSQL_DATABASE_URL (or MYSQL_URL/DATABASE_URL) with a mysql:// URL must be set in CI"
            );
            return;
        };

        let options = DbPoolOptions {
            max_connections: 1,
            min_connections: 1,
            ..Default::default()
        };
        let pool = init_mysql_pool_with_options(&url, options)
            .await
            .expect("failed to initialize MySQL pool");

        let tz: String = sqlx::query_scalar("SELECT @@session.time_zone")
            .fetch_one(&pool)
            .await
            .expect("read session time_zone");
        assert_eq!(tz, "+00:00");

        let id = uuid::Uuid::new_v4();
        let email = format!("tz-{}@example.com", id.simple());
        let id_bytes = id.as_bytes().to_vec();
        sqlx::query("INSERT INTO users (id, email, password_hash) VALUES (?, ?, 'x')")
            .bind(&id_bytes)
            .bind(&email)
            .execute(&pool)
            .await
            .expect("insert omitting created_at");

        let created_at: chrono::NaiveDateTime =
            sqlx::query_scalar("SELECT created_at FROM users WHERE id = ?")
                .bind(&id_bytes)
                .fetch_one(&pool)
                .await
                .expect("read created_at");
        let drift = (chrono::Utc::now().naive_utc() - created_at)
            .num_seconds()
            .abs();
        assert!(drift <= 2, "created_at drift {drift}s exceeds 2s");

        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(&id_bytes)
            .execute(&pool)
            .await
            .expect("delete test user");
    }

    #[test]
    fn non_conflict_errors_never_classify() {
        assert!(!is_transient_write_conflict(&AppError::InvalidCredentials));
        assert!(!is_transient_write_conflict(&AppError::Database(
            crate::db::DbError::new("boom")
        )));
        assert!(!is_transient_write_conflict(&AppError::Internal));
    }

    #[tokio::test]
    async fn write_conflict_retry_runs_non_conflict_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let result: Result<(), AppError> = with_write_conflict_retry(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err(AppError::InvalidCredentials) }
        })
        .await;
        assert!(matches!(result, Err(AppError::InvalidCredentials)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn write_conflict_retry_returns_ok_attempt_value() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let result: Result<u32, AppError> = with_write_conflict_retry(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(7) }
        })
        .await;
        assert_eq!(result.expect("ok value"), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[derive(Debug)]
    struct MockSqlDbError {
        code: Option<String>,
        message: String,
    }

    impl std::fmt::Display for MockSqlDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for MockSqlDbError {}

    impl sqlx::error::DatabaseError for MockSqlDbError {
        fn message(&self) -> &str {
            &self.message
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.as_deref().map(std::borrow::Cow::Borrowed)
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
    }

    fn sql_error(code: Option<&str>, message: &str) -> AppError {
        AppError::Database(crate::db::DbError::from(sqlx::Error::Database(Box::new(
            MockSqlDbError {
                code: code.map(str::to_owned),
                message: message.to_owned(),
            },
        ))))
    }

    #[test]
    fn sql_deadlock_and_serialization_codes_classify_by_code_only() {
        assert!(is_transient_write_conflict(&sql_error(
            Some("40P01"),
            "deadlock detected"
        )));
        assert!(is_transient_write_conflict(&sql_error(
            Some("40001"),
            "could not serialize access"
        )));
        assert!(!is_transient_write_conflict(&sql_error(
            Some("23505"),
            "deadlock 40P01 serialization 40001"
        )));
        assert!(!is_transient_write_conflict(&sql_error(
            None,
            "ERROR: deadlock detected (SQLSTATE 40P01)"
        )));
    }

    #[tokio::test]
    async fn write_conflict_retry_retries_sql_deadlock_until_success() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let result: Result<u32, AppError> = with_write_conflict_retry(|| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt < 2 {
                    Err(sql_error(Some("40001"), "serialization failure"))
                } else {
                    Ok(9)
                }
            }
        })
        .await;
        assert_eq!(result.expect("third attempt succeeds"), 9);
        assert_eq!(calls.load(Ordering::SeqCst), WRITE_CONFLICT_MAX_ATTEMPTS);
    }

    #[tokio::test]
    async fn write_conflict_retry_bounds_deadlock_attempts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let result: Result<(), AppError> = with_write_conflict_retry(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err(sql_error(Some("40P01"), "deadlock detected")) }
        })
        .await;
        assert!(matches!(result, Err(AppError::Database(_))));
        assert_eq!(calls.load(Ordering::SeqCst), WRITE_CONFLICT_MAX_ATTEMPTS);
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_deadlock_classifies_as_transient_write_conflict() {
        dotenvy::dotenv().ok();
        let Ok(url) = std::env::var("DATABASE_URL") else {
            assert!(
                std::env::var_os("CI").is_none(),
                "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
            );
            eprintln!("SKIP: postgres deadlock classification needs DATABASE_URL");
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&url)
            .await
            .expect("connect postgres test pool");
        let seed = uuid::Uuid::new_v4().into_bytes();
        let key_a = i64::from_be_bytes(seed[..8].try_into().expect("8 bytes"));
        let key_b = i64::from_be_bytes(seed[8..16].try_into().expect("8 bytes"));
        let mut tx_a = pool.begin().await.expect("tx a");
        let mut tx_b = pool.begin().await.expect("tx b");
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(key_a)
            .execute(&mut *tx_a)
            .await
            .expect("tx a locks key_a");
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(key_b)
            .execute(&mut *tx_b)
            .await
            .expect("tx b locks key_b");

        let (first, second) = tokio::join!(
            async {
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(key_b)
                    .execute(&mut *tx_a)
                    .await
            },
            async {
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(key_a)
                    .execute(&mut *tx_b)
                    .await
            }
        );
        let err = first
            .err()
            .or_else(|| second.err())
            .expect("opposite advisory lock order must deadlock one transaction");
        let app_err = AppError::from(err);
        assert!(
            is_transient_write_conflict(&app_err),
            "real PostgreSQL deadlock error must classify: {app_err:?}"
        );
        let _ = tx_a.rollback().await;
        let _ = tx_b.rollback().await;
    }
}
