use std::sync::Arc;

use sqlx::{PgPool, postgres::PgConnectOptions};

use crate::{
    auth::service::AuthServiceImpl,
    config::{AppConfig, Config, DatabaseBackend},
    db::DatabaseStore,
    email::{dispatcher::EmailDispatcher, hook::SharedEmailSender},
    error::{AppError, ConfigError},
    oauth::OAuthService,
    ratelimit::RateLimiter,
    session::SessionService,
    totp::service::TotpService,
};

/// Constructs an [`EmailDispatcher`] from application config and optional email sender.
pub fn create_email_dispatcher(
    config: &Config,
    sender: Option<SharedEmailSender>,
) -> Arc<EmailDispatcher> {
    Arc::new(
        EmailDispatcher::new(sender, config.email_dispatch_timeout)
            .with_base_url(&config.base_url)
            .with_outbox_config(config),
    )
}

/// Constructs a default [`EmailDispatcher`] with no sender from application config.
pub fn default_email_dispatcher(config: &Config) -> Arc<EmailDispatcher> {
    create_email_dispatcher(config, None)
}

/// Lazy pool standing in for backends whose services are still pool-typed.
///
/// Provably inert: the target is `metal-auth-placeholder.invalid` (RFC 2606
/// `.invalid` never resolves) on port 1, set explicitly so `PGHOST`/`PGPORT`
/// in the environment cannot redirect it at a real database (`new()` reads
/// both). Any use fails fast with a connection error instead of touching the
/// wrong DB's outbox/2FA tables. #119 removes it with the store-backed retype.
pub(crate) fn placeholder_pool() -> PgPool {
    tracing::warn!(
        event = "placeholder_pool_in_use",
        reason =
            "pool-typed services pending #119 retype; DB-backed calls on this backend fail fast",
    );
    PgPool::connect_lazy_with(placeholder_options())
}

/// Options behind [`placeholder_pool`]; split out so tests pin the target
/// without opening a connection.
fn placeholder_options() -> PgConnectOptions {
    PgConnectOptions::new()
        .host("metal-auth-placeholder.invalid")
        .port(1)
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub pool: PgPool,
    pub store: Arc<dyn DatabaseStore>,
    pub config: Config,
    pub auth_config: Arc<AppConfig>,
    pub auth_service: Arc<AuthServiceImpl>,
    pub email_dispatcher: Option<Arc<EmailDispatcher>>,
    pub session_service: Arc<SessionService>,
    pub rate_limiter: Arc<RateLimiter>,
    pub oauth_service: Arc<OAuthService>,
    pub totp_service: Arc<TotpService>,
}

impl AppState {
    #[cfg(feature = "postgres")]
    pub fn new(pool: PgPool, config: Config) -> Result<Self, AppError> {
        let auth_config = Arc::new(AppConfig::from_env()?);
        let store: Arc<dyn DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        Self::with_configs_dispatcher_and_store(pool, config, auth_config, None, store)
    }

    pub fn new_with_store(store: Arc<dyn DatabaseStore>, config: Config) -> Result<Self, AppError> {
        let auth_config = Arc::new(AppConfig::from_env()?);
        // The injected store selects the backend. Only Postgres builds a pool
        // from the URL; other backends get an inert lazy placeholder
        // (unroutable by construction, any use fails fast; pool-typed
        // services are #119's scope).
        let pool = match config.backend {
            DatabaseBackend::Postgres => {
                PgPool::connect_lazy(&config.database_url).map_err(AppError::from)?
            }
            DatabaseBackend::Mysql | DatabaseBackend::Mongodb => placeholder_pool(),
        };
        Self::with_configs_dispatcher_and_store(pool, config, auth_config, None, store)
    }

    pub fn with_auth_config(mut self, auth_config: Arc<AppConfig>) -> Result<Self, AppError> {
        let dispatcher = self
            .email_dispatcher
            .clone()
            .unwrap_or_else(|| default_email_dispatcher(&self.config));
        self.auth_service = Arc::new(AuthServiceImpl::new(
            self.pool.clone(),
            Arc::clone(&auth_config),
            dispatcher,
        )?);
        self.auth_config = auth_config;
        Ok(self)
    }

    pub fn with_auth_service(mut self, service: Arc<AuthServiceImpl>) -> Self {
        self.auth_config = Arc::clone(&service.config);
        self.auth_service = service;
        self
    }

    pub fn with_oauth_service(mut self, service: Arc<OAuthService>) -> Self {
        self.oauth_service = service;
        self
    }

    /// Builds an [`AppState`] from config, connecting what the configured backend needs.
    ///
    /// Postgres reuses the pool-typed constructor; other backends pair the backend's
    /// real store with an inert lazy placeholder pool (pool-typed services are
    /// #119's scope; construction opens no connections). The outbox worker is
    /// store-backed, so it starts on every backend (without a sender it performs maintenance only).
    /// `Config::validate` already rejects a backend whose
    /// Cargo feature is off, so the trailing arm is unreachable defense-in-depth.
    pub async fn with_dispatcher_for_backend(
        config: Config,
        auth_config: Arc<AppConfig>,
        email_dispatcher: Arc<EmailDispatcher>,
    ) -> Result<Self, AppError> {
        config.validate().map_err(AppError::Config)?;
        match config.backend {
            #[cfg(feature = "postgres")]
            DatabaseBackend::Postgres => {
                let pool = crate::db::init_pool(&config).await?;
                Self::with_dispatcher(pool, config, auth_config, email_dispatcher)
            }
            #[cfg(feature = "mysql")]
            DatabaseBackend::Mysql => {
                let pool = crate::db::init_mysql_pool(&config).await?;
                let store: Arc<dyn DatabaseStore> = Arc::new(crate::db::MySqlStore::new(pool));
                Self::with_configs_dispatcher_and_store(
                    placeholder_pool(),
                    config,
                    auth_config,
                    Some(email_dispatcher),
                    store,
                )
            }
            #[cfg(feature = "mongodb")]
            DatabaseBackend::Mongodb => {
                let store: Arc<dyn DatabaseStore> =
                    Arc::new(crate::db::mongo::init_mongo_store(&config).await?);
                Self::with_configs_dispatcher_and_store(
                    placeholder_pool(),
                    config,
                    auth_config,
                    Some(email_dispatcher),
                    store,
                )
            }
            #[allow(unreachable_patterns)]
            _ => Err(AppError::Config(ConfigError::InvalidValue {
                field: "database_url",
                reason: "backend requested but its Cargo feature is not enabled",
            })),
        }
    }

    #[cfg(feature = "postgres")]
    pub fn with_dispatcher(
        pool: PgPool,
        config: Config,
        auth_config: Arc<AppConfig>,
        email_dispatcher: Arc<EmailDispatcher>,
    ) -> Result<Self, AppError> {
        Self::with_configs_and_dispatcher(pool, config, auth_config, Some(email_dispatcher))
    }

    #[cfg(feature = "postgres")]
    pub fn with_configs_and_dispatcher(
        pool: PgPool,
        config: Config,
        auth_config: Arc<AppConfig>,
        email_dispatcher: Option<Arc<EmailDispatcher>>,
    ) -> Result<Self, AppError> {
        let store: Arc<dyn DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        Self::with_configs_dispatcher_and_store(pool, config, auth_config, email_dispatcher, store)
    }

    pub fn with_configs_dispatcher_and_store(
        pool: PgPool,
        config: Config,
        auth_config: Arc<AppConfig>,
        email_dispatcher: Option<Arc<EmailDispatcher>>,
        store: Arc<dyn DatabaseStore>,
    ) -> Result<Self, AppError> {
        // Single construction choke point for every `AppState` constructor: a router can
        // never be built from a config the dispatcher mode or CORS rules reject.
        if store.backend() != config.backend {
            return Err(AppError::Config(ConfigError::InvalidValue {
                field: "backend",
                reason: "injected store backend does not match configured database backend",
            }));
        }
        config.validate().map_err(AppError::Config)?;

        // Store injection for caller-supplied dispatchers: the outbox worker
        // claims through the backend store, so every dispatcher needs it
        // attached before `AuthServiceImpl::new` fires
        // `ensure_worker_started`. Non-Postgres configs also derive the
        // outbox settings here, since an injected dispatcher skips the
        // default-path `with_outbox_config`.
        let email_dispatcher = email_dispatcher.map(|supplied| {
            let configured = if config.backend != DatabaseBackend::Postgres {
                supplied.as_ref().clone().with_outbox_config(&config)
            } else {
                supplied.as_ref().clone()
            };
            Arc::new(configured.with_store(Arc::clone(&store)))
        });

        let dispatcher = email_dispatcher.clone().unwrap_or_else(|| {
            Arc::new(
                default_email_dispatcher(&config)
                    .as_ref()
                    .clone()
                    .with_store(Arc::clone(&store)),
            )
        });

        let auth_service = Arc::new(AuthServiceImpl::new(
            pool.clone(),
            Arc::clone(&auth_config),
            dispatcher,
        )?);

        let shared_config = Arc::new(config.clone());
        let totp_service = Arc::new(TotpService::new(
            pool.clone(),
            Arc::clone(&shared_config),
            Arc::clone(&auth_config),
        ));
        let session_service = Arc::new(SessionService::new(
            pool.clone(),
            Arc::clone(&shared_config),
        ));
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            shared_config,
            Arc::clone(&session_service),
            Arc::clone(&totp_service),
        )?);
        let rate_limiter = Arc::new(RateLimiter::with_config(config.rate_limit.clone()));
        if config.rate_limit.enabled {
            match tokio::runtime::Handle::try_current() {
                Ok(_) => {
                    Arc::clone(&rate_limiter).start_cleanup_task(config.rate_limit.window());
                }
                Err(_) => {
                    tracing::warn!(
                        event = "rate_limiter_cleanup_skipped",
                        reason = "no_tokio_runtime",
                    );
                }
            }
        }

        Ok(Self {
            pool,
            store,
            config,
            auth_config,
            auth_service,
            email_dispatcher,
            session_service,
            rate_limiter,
            oauth_service,
            totp_service,
        })
    }

    #[cfg(feature = "postgres")]
    pub fn with_email_dispatcher(
        pool: PgPool,
        config: Config,
        email_dispatcher: Option<Arc<EmailDispatcher>>,
    ) -> Result<Self, AppError> {
        let auth_config = Arc::new(AppConfig::from_env()?);
        Self::with_configs_and_dispatcher(pool, config, auth_config, email_dispatcher)
    }

    pub fn db(&self) -> &PgPool {
        &self.pool
    }

    pub fn store(&self) -> &Arc<dyn DatabaseStore> {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn valid_config() -> Config {
        Config {
            database_url: "postgres://localhost/test".into(),
            backend: crate::config::DatabaseBackend::Postgres,
            mongo: None,
            port: 3000,
            allowed_origins: vec![],
            allowed_methods: vec!["GET".into()],
            allowed_headers: vec!["Content-Type".into()],
            max_connections: 5,
            min_connections: 1,
            base_url: "https://example.com".into(),
            email_dispatch_timeout: Duration::from_secs(10),
            async_email_dispatch: true,
            outbox_poll_interval: Duration::from_millis(
                crate::config::DEFAULT_OUTBOX_POLL_INTERVAL_MS,
            ),
            outbox_batch_size: crate::config::DEFAULT_OUTBOX_BATCH_SIZE,
            outbox_max_retries: crate::config::DEFAULT_OUTBOX_MAX_RETRIES,
            outbox_initial_backoff: Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_INITIAL_BACKOFF_SECS,
            ),
            outbox_max_backoff: Duration::from_secs(crate::config::DEFAULT_OUTBOX_MAX_BACKOFF_SECS),
            outbox_sent_retention: Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_SENT_RETENTION_SECS,
            ),
            session: crate::config::SessionConfig::default(),
            rate_limit: crate::config::RateLimitConfig::default(),
            oauth: crate::config::OAuthConfig::default(),
            totp: crate::config::TotpConfig::default(),
            auth: Default::default(),
            trust_proxy_hops: 0,
        }
    }

    #[test]
    fn create_email_dispatcher_propagates_base_url() {
        let config = valid_config();
        let dispatcher = create_email_dispatcher(&config, None);
        assert_eq!(dispatcher.base_url(), Some("https://example.com"));
    }

    #[test]
    fn placeholder_pool_target_is_unroutable() {
        let options = super::placeholder_options();
        assert_eq!(options.get_host(), "metal-auth-placeholder.invalid");
        assert_eq!(options.get_port(), 1);
    }

    #[tokio::test]
    async fn default_email_dispatcher_has_no_sender() {
        let config = valid_config();
        let dispatcher = default_email_dispatcher(&config);
        // A dispatcher with no sender returns None on dispatch (warns, never panics).
        let payload = crate::email::VerificationEmailPayload {
            user_id: uuid::Uuid::new_v4(),
            to: "user@example.com".into(),
            token: "tok".into(),
            url: "https://example.com/auth/verify/email?token=tok".into(),
            expires_at: chrono::Utc::now(),
        };
        let handle = dispatcher.dispatch_verification(payload).await;
        assert!(handle.is_none(), "no sender → dispatch returns None");
    }

    #[tokio::test]
    async fn with_configs_and_dispatcher_rejects_invalid_config() {
        let bad_config = Config {
            database_url: "".into(), // fails validate()
            ..valid_config()
        };
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let auth_config = Arc::new(AppConfig::default());
        let result = AppState::with_configs_and_dispatcher(pool, bad_config, auth_config, None);
        assert!(
            matches!(result, Err(AppError::Config(_))),
            "invalid config must be rejected"
        );
    }

    #[tokio::test]
    async fn app_state_initializes_session_service_and_rate_limiter() {
        let config = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let auth_config = Arc::new(AppConfig::default());
        let state = AppState::with_configs_and_dispatcher(pool, config, auth_config, None)
            .expect("valid AppState initialization");

        // Verify session_service is constructed and wired
        let _ = state.session_service.clone();

        // Verify rate_limiter is constructed and can evaluate rate limits
        assert!(
            state
                .rate_limiter
                .allow("test_key", 10, Duration::from_secs(60))
        );
    }

    #[tokio::test]
    async fn app_state_initialization_does_not_panic_outside_tokio_runtime() {
        let config = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let auth_config = Arc::new(AppConfig::default());
        let handle = std::thread::spawn(move || {
            AppState::with_configs_and_dispatcher(pool, config, auth_config, None)
        });
        let state = handle
            .join()
            .expect("thread must not panic")
            .expect("valid AppState initialization");
        assert!(
            state
                .rate_limiter
                .allow("sync_key", 5, Duration::from_secs(60))
        );
    }

    struct StubSender;

    #[async_trait::async_trait]
    impl crate::email::hook::EmailSender for StubSender {
        async fn send_verification_email(
            &self,
            _payload: crate::email::VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            Ok(())
        }

        async fn send_password_reset_email(
            &self,
            _payload: crate::email::PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            Ok(())
        }
    }

    // Sender-bearing dispatcher as a caller would inject it: bare `new`
    // carries no store and never saw `with_outbox_config`.
    fn sender_bearing_dispatcher() -> Arc<EmailDispatcher> {
        let sender: crate::email::hook::SharedEmailSender = Arc::new(StubSender);
        Arc::new(EmailDispatcher::new(Some(sender), Duration::from_secs(1)))
    }

    // `worker_started` is private to the dispatcher module; the `Debug` output
    // carries the store bit, and the dispatcher suite proves an attached store
    // means the worker spawns — so asserting the stored dispatcher's flag
    // covers the choke point.
    fn gate_flag(stored: &Arc<EmailDispatcher>) -> String {
        format!("{stored:?}")
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn injected_dispatcher_carries_store_on_mysql() {
        let config = Config {
            database_url: "mysql://localhost/test".into(),
            backend: DatabaseBackend::Mysql,
            ..valid_config()
        };
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let store: Arc<dyn DatabaseStore> = Arc::new(crate::db::MySqlStore::new(
            sqlx::MySqlPool::connect_lazy("mysql://localhost/test").unwrap(),
        ));
        let state = AppState::with_configs_dispatcher_and_store(
            pool,
            config,
            Arc::new(AppConfig::default()),
            Some(sender_bearing_dispatcher()),
            store,
        )
        .expect("valid AppState initialization");
        let stored = state
            .email_dispatcher
            .as_ref()
            .expect("injected dispatcher is stored");
        assert!(stored.sender().is_some(), "injection keeps the sender");
        assert!(
            gate_flag(stored).contains("store: true"),
            "injected dispatcher must carry the backend store on MySQL"
        );
    }

    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn injected_dispatcher_carries_store_on_mongodb() {
        let config = Config {
            database_url: "mongodb://localhost:27017/test_db".into(),
            backend: DatabaseBackend::Mongodb,
            mongo: Some(crate::config::MongoConfig {
                database_name: "test_db".into(),
                ..Default::default()
            }),
            ..valid_config()
        };
        // Parse-only options and a lazy client: no connection is opened.
        let options = mongodb::options::ClientOptions::parse("mongodb://localhost:27017/test_db")
            .await
            .expect("parse-only client options");
        let client = mongodb::Client::with_options(options).expect("lazy client");
        let store: Arc<dyn DatabaseStore> = Arc::new(crate::db::mongo::MongoStore::new(
            client, "test_db", false, true,
        ));
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_dispatcher_and_store(
            pool,
            config,
            Arc::new(AppConfig::default()),
            Some(sender_bearing_dispatcher()),
            store,
        )
        .expect("valid AppState initialization");
        let stored = state
            .email_dispatcher
            .as_ref()
            .expect("injected dispatcher is stored");
        assert!(stored.sender().is_some(), "injection keeps the sender");
        assert!(
            gate_flag(stored).contains("store: true"),
            "injected dispatcher must carry the backend store on MongoDB"
        );
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn injected_dispatcher_carries_store_on_postgres() {
        let config = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let store: Arc<dyn DatabaseStore> = Arc::new(crate::db::postgres::PostgresStore::new(
            PgPool::connect_lazy("postgres://localhost/test").unwrap(),
        ));
        let state = AppState::with_configs_dispatcher_and_store(
            pool,
            config,
            Arc::new(AppConfig::default()),
            Some(sender_bearing_dispatcher()),
            store,
        )
        .expect("valid AppState initialization");
        let stored = state
            .email_dispatcher
            .as_ref()
            .expect("injected dispatcher is stored");
        assert!(
            gate_flag(stored).contains("store: true"),
            "Postgres must not drop an injected dispatcher's store"
        );
    }
}
