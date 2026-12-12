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
#[cfg(any(feature = "postgres", feature = "mysql"))]
use crate::error::AppError;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use crate::error::ConfigError;

pub mod models;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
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
        .max_lifetime(options.max_lifetime);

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
}
