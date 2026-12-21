#![allow(dead_code)]

use std::future::Future;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use std::sync::Arc;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use std::time::Duration;

#[cfg(feature = "axum")]
use axum::body::Body;
use http::{HeaderMap, header};
#[cfg(feature = "axum")]
use http::{Method, Request, StatusCode};
use metal_auth::AppConfig;
#[cfg(feature = "axum")]
use metal_auth::ErrorCode;
#[cfg(feature = "postgres")]
use metal_auth::User;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use metal_auth::{AppState, Config, EmailDispatcher, email::test_utils::CapturingEmailSender};
#[cfg(feature = "postgres")]
use sqlx::PgPool;
use uuid::Uuid;

/// In-process database serialization mutex for tests running within the same binary process.
///
/// Note: Cargo compiles each integration test file (`tests/*.rs`) into a separate OS process.
/// Logical cross-binary test isolation is guaranteed by `dynamic_email()` and unique UUID keys,
/// except for global statements (the two-factor prune, the outbox discard/claim): each binary
/// gets its own database below, so those can only ever touch their own fixtures.
/// Global table truncation (`truncate_tables`) must not be called during parallel multi-binary
/// test runs without PostgreSQL-level advisory locking (`pg_advisory_lock`).
pub static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Process-wide setup serializer: creating and migrating the binary database once.
#[cfg(feature = "postgres")]
static SETUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Database name for this test binary, derived from `DATABASE_URL` and the binary name.
///
/// Every `tests/*.rs` file compiles to its own OS process pointing at one schema, so a
/// global statement in one binary (the two-factor prune, the outbox discard/claim) deletes
/// rows another binary just seeded. `DB_LOCK` cannot help across processes. Giving each
/// binary its own `{base}_{binary}` database (created on first use; `init_pool` migrates
/// it) isolates all of them without touching `src/`. Lib tests keep the base database.
#[cfg(feature = "postgres")]
fn binary_database_name(base_url: &str) -> String {
    let base = database_name_of(base_url);
    let stem = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_stem()?.to_str()?.to_string().into())
        .unwrap_or_else(|| "shared".to_string());
    let stem = match stem.rsplit_once('-') {
        Some((prefix, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            prefix.to_string()
        }
        _ => stem,
    };
    let mut sanitized: String = stem
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b.to_ascii_lowercase() as char
            } else {
                '_'
            }
        })
        .collect();
    sanitized.truncate(32);
    let mut name = format!("{base}_{sanitized}");
    name.truncate(63);
    name
}

/// Path segment of a Postgres URL (`db` in `postgres://host/db?opt=1`), without decoding.
#[cfg(feature = "postgres")]
fn database_name_of(url: &str) -> &str {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let path_start = after_scheme.find('/').map(|i| i + 1).unwrap_or(0);
    if path_start == 0 || path_start >= after_scheme.len() {
        return "metal_auth_test";
    }
    let rest = &after_scheme[path_start..];
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    if end == 0 {
        "metal_auth_test"
    } else {
        &rest[..end]
    }
}

/// Swaps the path segment of a Postgres URL, preserving authority and query string.
#[cfg(feature = "postgres")]
fn with_database_name(url: &str, db_name: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    let after_scheme = &url[scheme_end..];
    match after_scheme.find('/') {
        Some(slash) => {
            let rest = &after_scheme[slash + 1..];
            let query_start = rest.find(['?', '#']).unwrap_or(rest.len());
            format!(
                "{}/{}{}",
                &url[..scheme_end + slash],
                db_name,
                &rest[query_start..]
            )
        }
        None => format!("{url}/{db_name}"),
    }
}

/// Creates the binary database when missing; a name clash with another binary is impossible
/// because the name carries this binary's stem, and same-process setups hold `SETUP_LOCK`.
#[cfg(feature = "postgres")]
async fn ensure_binary_database(admin_url: &str, db_name: &str) {
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url)
        .await
        .expect("DATABASE_URL is set, so the DB-backed test must connect");
    // Safe: `db_name` is built by `binary_database_name` from alphanumerics and `_`
    // only (base names come from our own `DATABASE_URL`), so no injection is possible.
    let create = sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{}\"",
        db_name.replace('"', "\"\"")
    ));
    match sqlx::query(create).execute(&admin).await {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.code() == Some("42P04".into()) => {}
        Err(e) => panic!("create isolated test database {db_name}: {e}"),
    }
    admin.close().await;
}

/// URL of a fresh per-app database derived from `base_url`, created when missing.
///
/// The DB-backed shared-state limiter budgets by client IP, and parallel
/// tests in one binary collapse to the same default IP, so a shared
/// database spends one budget across every test. Binaries with their own
/// setup helpers must route through here instead of the base URL.
#[cfg(feature = "postgres")]
pub async fn unique_test_database_url(base_url: &str) -> String {
    let mut name = binary_database_name(base_url);
    name.truncate(54);
    name.push_str(&format!("_{}", &Uuid::new_v4().simple().to_string()[..8]));
    ensure_binary_database(base_url, &name).await;
    with_database_name(base_url, &name)
}

/// Worker threads for the concurrency tests.
pub const CONCURRENT_WORKER_THREADS: usize = 5;

/// Runs `body` on a multi-thread runtime so simultaneously dispatched requests actually race.
///
/// A current-thread runtime serializes them at their first await, which would make a
/// concurrency assertion pass without ever racing. Blocks the calling test thread, so use it
/// from a plain `#[test]`, not from `#[tokio::test]`.
pub fn block_on_concurrent<F: Future>(body: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(CONCURRENT_WORKER_THREADS)
        .enable_all()
        .build()
        .expect("build multi-thread test runtime")
        .block_on(body)
}

// ─── Tracing capture support ─────────────────────────────────────────────────

/// Discarding global subscriber that reports maximum interest.
struct DiscardSubscriber;

impl tracing::Subscriber for DiscardSubscriber {
    // Levels above DEBUG stay uninteresting: the capturing subscribers are DEBUG too, so this
    // sink never widens what a capture records.
    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if metadata.level() <= &tracing::Level::DEBUG {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.level() <= &tracing::Level::DEBUG
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(0xDEAD)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {}

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Installs the permissive global tracing subscriber once per test binary, and repairs the
/// callsite interest cache. Call this before creating a scoped capture subscriber.
///
/// `tracing`'s interest cache is process-global while `set_default` is thread-local: a callsite
/// whose first hit lands on a thread with no subscriber is cached as `Interest::never()` and is
/// then dropped inside the `event!` macro on every thread, so a capture never sees it. With a
/// permissive global default that registration path resolves to `Interest::always()` instead, and
/// the captures — which still point at their own per-test buffers — cannot be disabled by a
/// concurrent test. Nothing is captured by this sink: it discards every event.
pub fn install_global_log_sink() {
    static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALLED.get_or_init(|| {
        // A second install cannot succeed; a host process that already set a global default is
        // equally fine, since the point is only that `get_global` is never `NoSubscriber`.
        let _ = tracing::subscriber::set_global_default(DiscardSubscriber);
        // `set_global_default` does not rebuild the cache, so callsites already disabled by an
        // earlier subscriber-less registration would otherwise stay off for the whole process.
        tracing::callsite::rebuild_interest_cache();
    });
}

/// Truncates all authentication and session domain tables with CASCADE.
#[cfg(feature = "postgres")]
pub async fn truncate_tables(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "TRUNCATE TABLE users, sessions, verification_tokens, password_reset_tokens, email_outbox, oauth_accounts CASCADE",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Structured test response envelope providing parsed JSON, status, raw body string, and headers.
#[derive(Debug, Clone)]
#[cfg(feature = "axum")]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub json: serde_json::Value,
    pub body_str: String,
}

#[cfg(feature = "axum")]
impl TestResponse {
    pub async fn from_response(resp: axum::response::Response) -> Self {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap_or_default();
        let body_str = String::from_utf8_lossy(&bytes).to_string();
        let json = serde_json::from_str(&body_str).unwrap_or(serde_json::Value::Null);
        Self {
            status,
            headers,
            json,
            body_str,
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn json(&self) -> &serde_json::Value {
        &self.json
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        self.json
            .get("code")
            .and_then(|c| c.as_str())
            .and_then(|s| serde_json::from_value(serde_json::Value::String(s.to_string())).ok())
    }
}

/// Shared test harness managing an in-memory Axum router, live PostgreSQL connection pool,
/// capturing email sender, and synchronous dispatch helpers.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
#[derive(Clone)]
pub struct TestApp {
    pub router: axum::Router,
    #[cfg(feature = "postgres")]
    pub pool: Option<PgPool>,
    pub state: AppState,
    pub email_sender: Arc<CapturingEmailSender>,
    pub base_url: String,
    /// Per-app client IP injected when a request carries no forwarded
    /// header. The shared-state limiter is DB-backed and the binary's
    /// database is shared by every test in the binary, so the collapsed
    /// default IP would spend one budget across all tests.
    pub client_ip: String,
    #[cfg(feature = "mongodb")]
    pub mongo_guard: Option<Arc<MongoTestGuard>>,
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
fn unique_test_client_ip() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("203.0.{}.{}", (n / 254) % 256 + 1, n % 254 + 1)
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
impl TestApp {
    /// Dispatches an arbitrary HTTP request against the test router.
    pub async fn dispatch(&self, req: Request<Body>) -> TestResponse {
        use tower::ServiceExt;
        let mut req = req;
        if req.headers().get("x-forwarded-for").is_none() {
            req.headers_mut().insert(
                "x-forwarded-for",
                self.client_ip.parse().expect("static test IP"),
            );
        }
        let resp = self
            .router
            .clone()
            .oneshot(req)
            .await
            .expect("test router oneshot dispatch failed");
        TestResponse::from_response(resp).await
    }

    /// Dispatches a JSON POST request against the test router.
    pub async fn post_json(&self, uri: &str, body: serde_json::Value) -> TestResponse {
        let req = json_request(Method::POST, uri, body);
        self.dispatch(req).await
    }

    /// Dispatches a JSON POST request with an explicit `Origin` header.
    pub async fn post_json_with_origin(
        &self,
        uri: &str,
        body: serde_json::Value,
        origin: &str,
    ) -> TestResponse {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, origin.parse().expect("valid origin header"));
        let req = json_request_with_headers(Method::POST, uri, body, headers);
        self.dispatch(req).await
    }

    /// Dispatches a JSON POST request with an explicit client IP (`x-forwarded-for`).
    pub async fn post_json_with_ip(
        &self,
        uri: &str,
        body: serde_json::Value,
        ip: &str,
    ) -> TestResponse {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            ip.parse().expect("valid x-forwarded-for header"),
        );
        let req = json_request_with_headers(Method::POST, uri, body, headers);
        self.dispatch(req).await
    }

    /// Dispatches an empty POST request (e.g. for logout or verify).
    pub async fn post_empty(&self, uri: &str) -> TestResponse {
        let req = empty_request(Method::POST, uri);
        self.dispatch(req).await
    }

    /// Dispatches an empty POST request with an `Authorization: Bearer <token>` header.
    pub async fn post_empty_with_bearer(&self, uri: &str, token: &str) -> TestResponse {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}")
                .parse()
                .expect("valid bearer header"),
        );
        let req = empty_request_with_headers(Method::POST, uri, headers);
        self.dispatch(req).await
    }

    /// Live Postgres pool. Panics on non-Postgres test apps; use `state.store()` there.
    #[cfg(feature = "postgres")]
    pub fn pool(&self) -> &PgPool {
        self.pool
            .as_ref()
            .expect("pool() called on a non-Postgres TestApp; use state.store() instead")
    }

    /// Convenience truncation helper using the test app's pool.
    #[cfg(feature = "postgres")]
    pub async fn truncate(&self) -> Result<(), sqlx::Error> {
        truncate_tables(self.pool()).await
    }

    /// Explicitly drops the isolated test MongoDB database if this [`TestApp`] was
    /// initialized via [`setup_mongo_test_app`].
    #[cfg(feature = "mongodb")]
    pub async fn teardown_mongo(&self) {
        if let Some(guard) = &self.mongo_guard {
            guard.drop_database().await;
        }
    }
}

/// Builds a JSON request with `application/json` Content-Type header.
#[cfg(feature = "axum")]
pub fn json_request(method: Method, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&body).expect("valid json body"),
        ))
        .expect("valid request")
}

/// Builds a JSON request with additional headers.
#[cfg(feature = "axum")]
pub fn json_request_with_headers(
    method: Method,
    uri: &str,
    body: serde_json::Value,
    headers: HeaderMap,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in &headers {
        builder = builder.header(k, v);
    }
    builder
        .body(Body::from(
            serde_json::to_vec(&body).expect("valid json body"),
        ))
        .expect("valid request")
}

/// Builds an empty-body request.
#[cfg(feature = "axum")]
pub fn empty_request(method: Method, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("valid empty request")
}

/// Builds an empty-body request with additional headers.
#[cfg(feature = "axum")]
pub fn empty_request_with_headers(method: Method, uri: &str, headers: HeaderMap) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in &headers {
        builder = builder.header(k, v);
    }
    builder.body(Body::empty()).expect("valid empty request")
}

/// Generates a randomized, unique dynamic email address for isolation.
pub fn dynamic_email() -> String {
    format!("journey_{}@example.com", Uuid::new_v4())
}

/// Generates a valid randomized dynamic password satisfying OWASP password policies.
pub fn dynamic_password() -> String {
    format!("JourneyPass!_{}", Uuid::new_v4())
}

/// Generates a randomized, unique client IP address in TEST-NET-2 (198.51.100.0/24) to avoid rate limit collisions.
pub fn dynamic_ip() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static IP_COUNTER: AtomicU32 = AtomicU32::new(1);
    let count = IP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let b = ((count >> 8) & 0xff) as u8;
    let c = (count & 0xff) as u8;
    format!("198.51.{b}.{c}")
}

/// DB query helper: counts total rows in the `users` table.
#[cfg(feature = "postgres")]
pub async fn count_users(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
}

/// DB query helper: counts rows in `users` matching the given email.
#[cfg(feature = "postgres")]
pub async fn count_users_by_email(pool: &PgPool, email: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
}

/// DB query helper: counts verification tokens for a specific user ID.
#[cfg(feature = "postgres")]
pub async fn count_verification_tokens_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM verification_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
}

/// DB query helper: counts password reset tokens for a specific user ID.
#[cfg(feature = "postgres")]
pub async fn count_reset_tokens_for_user(pool: &PgPool, user_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
}

/// DB query helper: checks whether a user's email has been verified.
#[cfg(feature = "postgres")]
pub async fn is_email_verified(pool: &PgPool, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
}

/// DB query helper: fetches a complete user row by user ID.
#[cfg(feature = "postgres")]
pub async fn get_user_by_id(pool: &PgPool, user_id: Uuid) -> Result<User, sqlx::Error> {
    sqlx::query_as::<_, User>(
        "SELECT id, email, password_hash, email_verified, created_at, updated_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

/// DB query helper: expires all password reset tokens for a user (sets expires_at to 1 hour in the past).
#[cfg(feature = "postgres")]
pub async fn expire_reset_tokens_for_user(pool: &PgPool, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE password_reset_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// DB query helper: expires all verification tokens for a user (sets expires_at to 1 hour in the past).
#[cfg(feature = "postgres")]
pub async fn expire_verification_tokens_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE verification_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// DB query helper: returns total count of outbox records.
#[cfg(feature = "postgres")]
pub async fn count_outbox_rows(pool: &PgPool) -> Result<i64, sqlx::Error> {
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM email_outbox")
        .fetch_one(pool)
        .await?;
    Ok(row.0)
}

/// DB query helper: returns all outbox records for a given recipient.
#[cfg(feature = "postgres")]
pub async fn get_outbox_rows_for_recipient(
    pool: &PgPool,
    recipient: &str,
) -> Result<Vec<metal_auth::EmailOutbox>, sqlx::Error> {
    sqlx::query_as::<sqlx::Postgres, metal_auth::EmailOutbox>(
        "SELECT id, recipient, email_type, payload, status, retry_count, next_retry_at, created_at, sent_at, failed_at, error_log FROM email_outbox WHERE recipient = $1 ORDER BY created_at ASC",
    )
    .bind(recipient)
    .fetch_all(pool)
    .await
}

/// Test-only pool ceiling.
///
/// Concurrency tests dispatch five requests at once and each holds more than one connection
/// in flight; the old ceiling of 5 sat exactly at the request count and timed out.
pub const TEST_POOL_MAX_CONNECTIONS: u32 = 10;

/// Test-only Argon2id cost floor: the cheapest parameters `AppConfig::validate` accepts.
///
/// Production defaults (65536/3/4) stay untouched; integration tests would otherwise need
/// ~87 minutes because every signup, dummy hash, and TOTP enrollment pays full cost.
pub fn test_auth_config() -> AppConfig {
    AppConfig {
        argon2_m_cost: 19456,
        argon2_t_cost: 2,
        argon2_p_cost: 1,
        ..AppConfig::default()
    }
}

/// Initializes a live-DB test app with the Argon2 floor and blocking email dispatcher.
#[cfg(all(feature = "postgres", feature = "axum"))]
pub async fn setup_test_app() -> Option<TestApp> {
    setup_test_app_with(|_| {}).await
}

/// Initializes a live-DB test app after letting the caller adjust its server config.
///
/// `AppState` owns its `Config`, so settings a test depends on — TOTP rate-limit budgets in
/// particular — must be fixed before the state is built.
#[cfg(all(feature = "postgres", feature = "axum"))]
pub async fn setup_test_app_with(customize: impl FnOnce(&mut Config)) -> Option<TestApp> {
    setup_test_app_inner(customize).await
}

#[cfg(all(feature = "postgres", feature = "axum"))]
async fn setup_test_app_inner(customize: impl FnOnce(&mut Config)) -> Option<TestApp> {
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    // A missing DATABASE_URL fails here: returning None would let every caller
    // skip via early return and report a false-green suite.
    let url = match std::env::var("DATABASE_URL") {
        Ok(val) => val,
        Err(std::env::VarError::NotPresent) => {
            panic!("DATABASE_URL must be set: DB-backed tests require a live database")
        }
        Err(e) => panic!("invalid DATABASE_URL environment variable: {e}"),
    };

    // Each test binary runs on its own database so a global statement in one binary can
    // never reap or discard rows seeded by another. Held through `init_pool`: creating and
    // migrating the binary database must not interleave with another setup in this process.
    let _setup = SETUP_LOCK.lock().await;
    let database_url = unique_test_database_url(&url).await;

    let mut cfg = Config {
        database_url,
        backend: metal_auth::config::DatabaseBackend::Postgres,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: TEST_POOL_MAX_CONNECTIONS,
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
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            // TOTP handlers resolve the key per operation; without it every call is a 500.
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: test_auth_config(),
        // These suites key rate limits per simulated client via x-forwarded-for.
        trust_proxy_hops: 1,
    };

    customize(&mut cfg);

    // Built from the customized config so `AppState.config` and the pool can never point at
    // different databases.
    let pool = metal_auth::db::init_pool_with_options(
        &cfg.database_url,
        metal_auth::db::DbPoolOptions {
            max_connections: cfg.max_connections,
            min_connections: cfg.min_connections,
            ..Default::default()
        },
    )
    .await
    .expect("DATABASE_URL is set, so the DB-backed test must connect");

    // Drop claimable rows a previous run of this binary left behind in its own database
    // before this app can deliver them to its own sender.
    metal_auth::db::outbox::discard_claimable_outbox(&pool)
        .await
        .expect("clear claimable outbox residue");

    let email_sender = Arc::new(CapturingEmailSender::new());
    let dispatcher = Arc::new(
        EmailDispatcher::new_blocking(
            Some(Arc::clone(&email_sender) as metal_auth::SharedEmailSender),
            Duration::from_secs(10),
        )
        .with_base_url("https://example.com"),
    );

    let state =
        AppState::with_dispatcher(pool.clone(), cfg, dispatcher).expect("create test app state");
    let router =
        metal_auth::handler::create_router(state.clone()).expect("create router for test app");

    Some(TestApp {
        router,
        #[cfg(feature = "postgres")]
        pool: Some(pool),
        state,
        email_sender,
        base_url: "https://example.com".into(),
        client_ip: unique_test_client_ip(),
        #[cfg(feature = "mongodb")]
        mongo_guard: None,
    })
}

/// Initializes a live MySQL test app with the Argon2 floor and capturing email sender.
/// Panics if `MYSQL_DATABASE_URL` (or `MYSQL_URL`) is unset, not a `mysql://` URL, or the
/// database cannot be reached or migrated.
#[cfg(all(feature = "mysql", feature = "axum"))]
pub async fn setup_mysql_test_app() -> TestApp {
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    let url = std::env::var("MYSQL_DATABASE_URL")
        .or_else(|_| std::env::var("MYSQL_URL"))
        .unwrap_or_else(|_| panic!("MYSQL_DATABASE_URL unset for the mysql target"));
    if !url.starts_with("mysql://") {
        panic!("MYSQL_DATABASE_URL must be a mysql:// URL for the mysql target");
    }

    let opts = metal_auth::db::DbPoolOptions {
        max_connections: TEST_POOL_MAX_CONNECTIONS,
        min_connections: 1,
        acquire_timeout: Duration::from_secs(3),
        max_retries: 1,
        ..Default::default()
    };
    let pool = metal_auth::db::init_mysql_pool_with_options(&url, opts)
        .await
        .expect("setup_mysql_test_app: connect or migrate failed; a failure, not a skip");
    let store: Arc<dyn metal_auth::DatabaseStore> = Arc::new(metal_auth::MySqlStore::new(pool));

    let cfg = Config {
        database_url: url,
        backend: metal_auth::config::DatabaseBackend::Mysql,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: TEST_POOL_MAX_CONNECTIONS,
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
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: test_auth_config(),
        // These suites key rate limits per simulated client via x-forwarded-for.
        trust_proxy_hops: 1,
    };

    let email_sender = Arc::new(CapturingEmailSender::new());
    let dispatcher = Arc::new(
        EmailDispatcher::new_blocking(
            Some(Arc::clone(&email_sender) as metal_auth::SharedEmailSender),
            Duration::from_secs(10),
        )
        .with_base_url("https://example.com"),
    );

    let state = AppState::with_configs_dispatcher_and_store(cfg, Some(dispatcher), store)
        .expect("setup_mysql_test_app: create test app state");
    let router = metal_auth::handler::create_router(state.clone())
        .expect("setup_mysql_test_app: create router");

    TestApp {
        router,
        #[cfg(feature = "postgres")]
        pool: None,
        state,
        email_sender,
        base_url: "https://example.com".into(),
        client_ip: unique_test_client_ip(),
        #[cfg(feature = "mongodb")]
        mongo_guard: None,
    }
}

/// Sanitizes and bounds a MongoDB database base name before appending a unique suffix.
pub fn sanitize_and_bound_mongo_db_name(base: &str) -> String {
    let mut sanitized: String = base
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '/' | '\\' | '.' | '"' | '*' | '<' | '>' | ':' | '|' | '?' | '$' | '\0' | ' '
            )
        })
        .collect();
    if sanitized.is_empty() {
        sanitized = "metal_auth_test".to_string();
    }
    let boundary = sanitized.floor_char_boundary(30);
    sanitized.truncate(boundary);
    if sanitized.is_empty() {
        sanitized = "metal_auth_test".to_string();
    }
    sanitized
}

/// Derives an isolated, bounded database name for MongoDB test fixtures.
///
/// MongoDB limits database names to strictly less than 64 bytes (maximum 63 bytes).
/// Appending a 32-character simple UUID suffix (`_` + 32 chars = 33 chars) requires
/// bounding the sanitized base name to at most 30 bytes so the total length
/// never exceeds 63 bytes.
pub fn mongo_test_database_name() -> String {
    let base = std::env::var("MONGO_DATABASE")
        .or_else(|_| std::env::var("MONGODB_DATABASE"))
        .unwrap_or_else(|_| "metal_auth_test".to_string());
    let prefix = sanitize_and_bound_mongo_db_name(&base);
    let mut name = format!("{}_{}", prefix, Uuid::new_v4().simple());
    let boundary = name.floor_char_boundary(63);
    name.truncate(boundary);
    name
}

/// RAII fixture guard that drops an isolated test MongoDB database when dropped or explicitly torn down.
#[cfg(feature = "mongodb")]
#[derive(Debug)]
pub struct MongoTestGuard {
    client: mongodb::Client,
    database_name: std::sync::Mutex<Option<String>>,
}

#[cfg(feature = "mongodb")]
impl MongoTestGuard {
    pub fn new(client: mongodb::Client, database_name: impl Into<String>) -> Self {
        Self {
            client,
            database_name: std::sync::Mutex::new(Some(database_name.into())),
        }
    }

    pub fn database_name(&self) -> Option<String> {
        self.database_name.lock().ok().and_then(|g| g.clone())
    }

    /// Explicitly drops the test database asynchronously.
    pub async fn drop_database(&self) {
        let db_name = self.database_name.lock().ok().and_then(|mut g| g.take());
        if let Some(name) = db_name {
            let _ = self.client.database(&name).drop().await;
        }
    }
}

#[cfg(feature = "mongodb")]
impl Drop for MongoTestGuard {
    fn drop(&mut self) {
        if let Some(name) = self.database_name.lock().ok().and_then(|mut g| g.take()) {
            let client = self.client.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = client.database(&name).drop().await;
                });
            }
        }
    }
}

/// Convenience test fixture wrapping a [`metal_auth::MongoStore`] and its [`MongoTestGuard`].
#[cfg(feature = "mongodb")]
pub struct MongoTestFixture {
    pub store: metal_auth::MongoStore,
    pub guard: MongoTestGuard,
}

#[cfg(feature = "mongodb")]
impl std::ops::Deref for MongoTestFixture {
    type Target = metal_auth::MongoStore;

    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

#[cfg(feature = "mongodb")]
impl MongoTestFixture {
    pub fn new(store: metal_auth::MongoStore, guard: MongoTestGuard) -> Self {
        Self { store, guard }
    }

    pub async fn teardown(&self) {
        self.guard.drop_database().await;
    }
}

/// Initializes a live MongoDB test app with the Argon2 floor and capturing email sender.
/// Panics if `MONGODB_URI` (or `MONGODB_URL` / `MONGO_URL`) is unset, not a `mongodb://` URL,
/// or the server cannot be reached.
///
/// Each call uses an isolated database name to prevent race conditions.
#[cfg(all(feature = "mongodb", feature = "axum"))]
pub async fn setup_mongo_test_app() -> TestApp {
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    let url = std::env::var("MONGODB_URI")
        .or_else(|_| std::env::var("MONGODB_URL"))
        .or_else(|_| std::env::var("MONGO_URL"))
        .unwrap_or_else(|_| panic!("MONGODB_URI unset for the mongo target"));
    if !url.starts_with("mongodb://") && !url.starts_with("mongodb+srv://") {
        panic!("MONGODB_URI must be a mongodb:// URL for the mongo target");
    }
    let db_name = mongo_test_database_name();
    let allow_standalone = std::env::var("MONGO_ALLOW_NON_TRANSACTIONAL_STANDALONE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let mut client_options = mongodb::options::ClientOptions::parse(&url)
        .await
        .expect("setup_mongo_test_app: connect failed; a failure, not a skip");
    client_options.connect_timeout = Some(Duration::from_secs(3));
    client_options.server_selection_timeout = Some(Duration::from_secs(3));
    let client = mongodb::Client::with_options(client_options)
        .expect("setup_mongo_test_app: client build failed; a failure, not a skip");
    let db = client.database(&db_name);
    db.run_command(mongodb::bson::doc! { "ping": 1 })
        .await
        .expect("setup_mongo_test_app: ping failed; a failure, not a skip");

    let hello_doc = db
        .run_command(mongodb::bson::doc! { "hello": 1 })
        .await
        .expect("setup_mongo_test_app: hello failed; a failure, not a skip");
    let is_replica_set = hello_doc.contains_key("setName")
        || hello_doc
            .get_str("msg")
            .map(|m| m == "isdbgrid")
            .unwrap_or(false);

    metal_auth::db::mongo::indexes::ensure_indexes(&db)
        .await
        .expect("Failed to create mongo indexes for test app");

    let mongo_store =
        metal_auth::MongoStore::new(client.clone(), &db_name, is_replica_set, allow_standalone);
    let store: Arc<dyn metal_auth::DatabaseStore> = Arc::new(mongo_store);

    let cfg = Config {
        database_url: url,
        backend: metal_auth::config::DatabaseBackend::Mongodb,
        mongo: Some(metal_auth::config::MongoConfig {
            database_name: db_name.clone(),
            allow_non_transactional_standalone: allow_standalone,
        }),
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: TEST_POOL_MAX_CONNECTIONS,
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
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: test_auth_config(),
        // These suites key rate limits per simulated client via x-forwarded-for.
        trust_proxy_hops: 1,
    };

    let email_sender = Arc::new(CapturingEmailSender::new());
    let dispatcher = Arc::new(
        EmailDispatcher::new_blocking(
            Some(Arc::clone(&email_sender) as metal_auth::SharedEmailSender),
            Duration::from_secs(10),
        )
        .with_base_url("https://example.com"),
    );

    let state = AppState::with_configs_dispatcher_and_store(cfg, Some(dispatcher), store)
        .expect("setup_mongo_test_app: create test app state");
    let router = metal_auth::handler::create_router(state.clone())
        .expect("setup_mongo_test_app: create router");
    let guard = Arc::new(MongoTestGuard::new(client, db_name));

    TestApp {
        router,
        #[cfg(feature = "postgres")]
        pool: None,
        state,
        email_sender,
        base_url: "https://example.com".into(),
        client_ip: unique_test_client_ip(),
        mongo_guard: Some(guard),
    }
}

// ─── Session and TOTP journey helpers ────────────────────────────────────────

/// The cookies a browser replays after login: session id plus its CSRF pair.
pub struct Session {
    pub sid: String,
    pub csrf: String,
}

pub fn extract_cookie_val(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=')
                    && k.trim() == name
                {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn extract_cookie_header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && s.starts_with(&format!("{name}="))
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Request carrying the session + CSRF cookies, the `x-csrf-token` header, and a client IP.
///
/// Protected TOTP routes sit behind CSRF middleware; omitting the header would test the CSRF
/// layer instead of the handler.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub fn session_request(
    app: &TestApp,
    method: Method,
    uri: &str,
    body: serde_json::Value,
    session: &Session,
    ip: &str,
) -> Request<Body> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!(
            "{}={}; csrf_token={}",
            app.state.config.session.cookie_name, session.sid, session.csrf
        )
        .parse()
        .expect("valid cookie header"),
    );
    headers.insert(
        "x-csrf-token",
        session.csrf.parse().expect("valid csrf header"),
    );
    headers.insert("x-forwarded-for", ip.parse().expect("valid ip header"));
    json_request_with_headers(method, uri, body, headers)
}

/// Next-step six-digit code for an enrolled base32 secret.
///
/// Confirm burns the current step, so a later proof must use a fresh one; +1 is still
/// inside the server's ±1 acceptance window.
pub fn next_totp_code(secret_base32: &str) -> String {
    code_at(
        secret_base32,
        metal_auth::totp::crypto::current_totp_counter() + 1,
    )
}

pub fn code_at(secret_base32: &str, counter: u64) -> String {
    let secret =
        metal_auth::totp::crypto::decode_totp_secret(secret_base32).expect("valid base32 secret");
    let code = metal_auth::totp::crypto::generate_totp(&secret, counter).expect("code");
    format!("{code:06}")
}

/// Six-digit code outside the acceptance band of the current step, so a rejection test
/// cannot accidentally present a valid code.
///
/// The server verifies against `clock_timestamp()`, not this process's clock, so the band is
/// widened by three steps either side before excluding it.
pub fn invalid_totp_code(secret_base32: &str) -> String {
    let counter = metal_auth::totp::crypto::current_totp_counter();
    let accepted: Vec<String> = (counter.saturating_sub(3)..=counter + 3)
        .map(|step| code_at(secret_base32, step))
        .collect();
    let mut candidate = (accepted[3].parse::<u32>().expect("six-digit code") + 1) % 1_000_000;
    loop {
        let code = format!("{candidate:06}");
        if !accepted.contains(&code) {
            return code;
        }
        candidate = (candidate + 1) % 1_000_000;
    }
}

/// Signs up and verifies the email through the in-process mailer.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn create_verified_user(app: &TestApp) -> (String, String) {
    let email = dynamic_email();
    let password = dynamic_password();

    let signup_resp = app
        .post_json(
            "/auth/signup",
            serde_json::json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(
        signup_resp.status(),
        StatusCode::OK,
        "signup failed: {}",
        signup_resp.body_str
    );

    let token = app
        .email_sender
        .verification_token_for(&email)
        .expect("signup must capture a verification token");
    let verify_resp = app
        .post_json("/auth/verify", serde_json::json!({ "token": token }))
        .await;
    assert_eq!(
        verify_resp.status(),
        StatusCode::OK,
        "email verification failed: {}",
        verify_resp.body_str
    );

    (email, password)
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn login(app: &TestApp, email: &str, password: &str) -> Session {
    let resp = app
        .post_json(
            "/auth/login",
            serde_json::json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "login failed: {}",
        resp.body_str
    );
    Session {
        sid: extract_cookie_val(&resp.headers, &app.state.config.session.cookie_name)
            .expect("session cookie"),
        csrf: extract_cookie_val(&resp.headers, "csrf_token").expect("csrf cookie"),
    }
}

/// Password login for a 2FA user: challenge token, no session cookie.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn challenge(app: &TestApp, email: &str, password: &str) -> String {
    let resp = app
        .post_json(
            "/auth/login",
            serde_json::json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "login failed: {}",
        resp.body_str
    );
    assert_eq!(resp.json["two_factor_required"], serde_json::json!(true));
    assert!(
        !resp.headers.contains_key(header::SET_COOKIE),
        "2FA login must not issue a session cookie"
    );
    resp.json["challenge_token"]
        .as_str()
        .expect("challenge token")
        .to_string()
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn enroll(
    app: &TestApp,
    session: &Session,
    ip: &str,
    password: &str,
) -> serde_json::Value {
    let resp = app
        .dispatch(session_request(
            app,
            Method::POST,
            "/auth/totp/enroll",
            serde_json::json!({ "password": password }),
            session,
            ip,
        ))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "enroll failed: {}",
        resp.body_str
    );
    resp.json.clone()
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn confirm(app: &TestApp, session: &Session, secret: &str, ip: &str) -> TestResponse {
    // Confirm at the current step: it stays inside the ±1 window across a step boundary
    // and under clock skew, unlike the lower edge. Later assertions use the next step.
    let counter = metal_auth::totp::crypto::current_totp_counter();
    let code = code_at(secret, counter);
    confirm_with_code(app, session, &code, ip).await
}

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn confirm_with_code(
    app: &TestApp,
    session: &Session,
    code: &str,
    ip: &str,
) -> TestResponse {
    app.dispatch(session_request(
        app,
        Method::POST,
        "/auth/totp/confirm",
        serde_json::json!({ "code": code }),
        session,
        ip,
    ))
    .await
}

/// Create a user, enroll, and confirm so 2FA is enabled.
///
/// Returns the pre-enablement session too: a password login for a 2FA user yields a
/// challenge, not a cookie, so later protected calls must reuse this session.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub async fn enabled_user(
    app: &TestApp,
    ip: &str,
) -> (String, String, String, Vec<String>, Session) {
    let (email, password) = create_verified_user(app).await;
    let session = login(app, &email, &password).await;
    let enrollment = enroll(app, &session, ip, &password).await;
    let secret = enrollment["secret_base32"]
        .as_str()
        .expect("secret_base32")
        .to_string();
    let backup_codes: Vec<String> = enrollment["backup_codes"]
        .as_array()
        .expect("backup_codes")
        .iter()
        .map(|code| code.as_str().expect("backup code string").to_string())
        .collect();

    let resp = confirm(app, &session, &secret, ip).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "confirm failed: {}",
        resp.body_str
    );

    (email, password, secret, backup_codes, session)
}

/// Resolves the user row behind an email so a journey can assert identity in `sessions`.
#[cfg(feature = "postgres")]
pub async fn user_id_for_email(pool: &PgPool, email: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
        .expect("user row must exist for the journey email")
}

#[cfg(feature = "postgres")]
pub async fn count_sessions_for_user(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count sessions")
}
