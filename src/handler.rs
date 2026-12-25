use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::Config;
use crate::error::{AppError, ConfigError};

#[cfg(feature = "axum")]
pub use crate::adapter::axum::router::PeerAddr;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use crate::adapter::axum::router::create_router;
#[cfg(feature = "axum")]
pub use cors::cors_layer;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod auth;
pub mod cors;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod oauth;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod session;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod totp;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use auth::routes as auth_routes;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use oauth::routes as oauth_routes;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use session::routes as session_routes;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use totp::routes as totp_routes;

/// Client address for audit logs and rate-limit keys.
///
/// The socket peer is the only source a client cannot forge, so it wins unless
/// `trust_proxy_hops > 0`. In that case every `X-Forwarded-For` field is read as one
/// comma-separated list in header order and its Nth entry from the right is used (each
/// trusted proxy appends one entry); a short list or a value that does not parse falls
/// back to the peer. `X-Real-IP` is never consulted. Missing both yields `None`; callers
/// that need a key collapse to `127.0.0.1`.
pub fn resolve_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_hops: u8,
) -> Option<IpAddr> {
    if trust_proxy_hops > 0
        && let Some(ip) = forwarded_entry(headers, trust_proxy_hops)
    {
        return Some(ip);
    }
    peer.map(|addr| addr.ip())
}

/// Nth-from-right entry across every `X-Forwarded-For` field, ignoring blank entries.
///
/// Reading only the first field would let a client-supplied value outrank the entry a
/// trusted proxy appended in a later field.
fn forwarded_entry(headers: &HeaderMap, hops: u8) -> Option<IpAddr> {
    let mut remaining = usize::from(hops).checked_sub(1)?;
    let values: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|v| v.to_str().ok())
        .collect::<Option<Vec<_>>>()?;

    for value in values.into_iter().rev() {
        for entry in value.rsplit(',').map(str::trim).filter(|e| !e.is_empty()) {
            if remaining == 0 {
                return entry.parse().ok();
            }
            remaining -= 1;
        }
    }
    None
}

/// Fallback rate-limit/audit key when no client address can be resolved.
pub(crate) const COLLAPSED_CLIENT_IP: &str = "127.0.0.1";

/// Rate-limit/audit key form of [`resolve_client_ip`], collapsed to
/// `COLLAPSED_CLIENT_IP` when neither a peer nor a trusted forwarded entry exists.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy_hops: u8) -> String {
    resolve_client_ip(headers, peer, trust_proxy_hops)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| COLLAPSED_CLIENT_IP.to_string())
}

/// Framework-neutral per-request context passed to extracted endpoint operations.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub headers: HeaderMap,
    pub peer: Option<SocketAddr>,
}

impl RequestContext {
    pub fn new(headers: HeaderMap, peer: Option<SocketAddr>) -> Self {
        Self { headers, peer }
    }
}

/// Framework-neutral HTTP reply returned by extracted endpoint operations.
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
}

impl HttpReply {
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Result<Self, AppError> {
        let vec = serde_json::to_vec(value).map_err(|err| {
            tracing::error!(error = %err, "response JSON serialization failed");
            AppError::Internal
        })?;
        Ok(Self {
            status,
            headers: vec![(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body: Bytes::from(vec),
        })
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    pub fn redirect(status: StatusCode, location: HeaderValue) -> Self {
        Self {
            status,
            headers: vec![(http::header::LOCATION, location)],
            body: Bytes::new(),
        }
    }
}

/// Framework-neutral route descriptor for endpoint registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub method: http::Method,
    pub path: &'static str,
}

/// Wire message shared by every rejected JSON request body except an oversized one.
pub const INVALID_JSON_BODY_MESSAGE: &str = "Invalid request body";

/// Failure class of a rejected JSON request body, shared by neutral parsing and the
/// Axum extractor path so both emit the same status and envelope.
///
/// `PayloadTooLarge` maps to 413 with the `AppError::PayloadTooLarge` message;
/// `Invalid` maps to 400 `VALIDATION_ERROR` with [`INVALID_JSON_BODY_MESSAGE`]. An Axum
/// missing or non-JSON Content-Type rejection normalizes to `Invalid`, never 415.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonBodyError {
    PayloadTooLarge,
    Invalid,
}

impl JsonBodyError {
    /// Classify an extractor rejection status: 413 stays 413, everything else is 400.
    pub fn from_status(status: StatusCode) -> Self {
        if status == StatusCode::PAYLOAD_TOO_LARGE {
            Self::PayloadTooLarge
        } else {
            Self::Invalid
        }
    }
}

impl From<JsonBodyError> for AppError {
    fn from(error: JsonBodyError) -> Self {
        match error {
            JsonBodyError::PayloadTooLarge => AppError::PayloadTooLarge,
            JsonBodyError::Invalid => {
                AppError::ValidationError(INVALID_JSON_BODY_MESSAGE.to_owned())
            }
        }
    }
}

impl From<JsonBodyError> for OpError {
    fn from(error: JsonBodyError) -> Self {
        Self::from(AppError::from(error))
    }
}

/// Neutral failure returned by every extracted endpoint operation.
///
/// Operations return `Ok(HttpReply)` only for success responses; every 4xx/5xx failure is
/// `Err(OpError)`. `error` owns the status, wire code, safe message, logging, and the
/// headers `AppError` renders (`WWW-Authenticate`, and `Retry-After` only for the
/// `AppError` variants that carry it). `headers` carries extra headers such as cleared or
/// challenge cookies, and `Retry-After` attached by the OAuth and TOTP rate-limit paths.
/// The Axum path renders `error` through `op_response`, appending `headers` after the
/// headers `AppError` already produced.
#[derive(Debug)]
pub struct OpError {
    pub error: AppError,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl OpError {
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    pub fn status(&self) -> StatusCode {
        self.error.status_code()
    }
}

impl From<AppError> for OpError {
    fn from(error: AppError) -> Self {
        Self {
            error,
            headers: Vec::new(),
        }
    }
}

/// Convert an operation result into an Axum response, appending extra failure headers.
///
/// Extra headers are appended (not replaced) so multiple `Set-Cookie` values survive.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub(crate) fn op_response(result: Result<HttpReply, OpError>) -> axum::response::Response {
    use axum::response::IntoResponse;

    match result {
        Ok(reply) => reply.into_response(),
        Err(OpError { error, headers }) => {
            let mut response = error.into_response();
            for (name, value) in headers {
                response.headers_mut().append(name, value);
            }
            response
        }
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let media_type = value.split(';').next().unwrap_or("").trim();
    let Some((kind, subtype)) = media_type.split_once('/') else {
        return false;
    };
    if !kind.eq_ignore_ascii_case("application") {
        return false;
    }
    if subtype.contains('/') {
        return false;
    }
    subtype.eq_ignore_ascii_case("json")
        || subtype
            .len()
            .checked_sub("+json".len())
            .is_some_and(|start| {
                start > 0
                    && subtype
                        .get(start..)
                        .is_some_and(|suffix| suffix.eq_ignore_ascii_case("+json"))
            })
}

/// Parse a JSON body with an explicit byte-size limit, matching the Axum `Json` extractor.
///
/// Content-Type is checked first: media type `application/json` or `application/*+json`
/// (case-insensitive, parameters after `;` ignored) is accepted; missing or other media
/// types are rejected as 400 [`INVALID_JSON_BODY_MESSAGE`], never 415. Then body length over
/// `max_bytes` yields 413 (`AppError::PayloadTooLarge`), and only then is the body parsed as
/// JSON, with malformed input yielding 400 [`INVALID_JSON_BODY_MESSAGE`].
pub fn parse_json_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: &[u8],
    max_bytes: usize,
) -> Result<T, AppError> {
    if !is_json_content_type(headers) {
        return Err(JsonBodyError::Invalid.into());
    }
    if body.len() > max_bytes {
        return Err(JsonBodyError::PayloadTooLarge.into());
    }
    serde_json::from_slice(body).map_err(|_| JsonBodyError::Invalid.into())
}

/// Refuse a config whose TOTP encryption key is absent or unusable.
///
/// Minting a challenge needs no key, but verifying one decrypts the stored secret, so a
/// keyless router issues challenges it can never redeem. `None` (no config at all) can be
/// proved just as little, so it is refused the same way. Fail at construction instead.
pub fn require_totp_key(config: Option<&Config>) -> Result<(), AppError> {
    let config = config.ok_or(ConfigError::InvalidValue {
        field: "totp.encryption_key",
        reason: "must be set to enable totp",
    })?;
    config
        .totp
        .encryption_key_bytes()
        .map(|_| ())
        .map_err(AppError::Config)
}

#[cfg(all(test, feature = "axum"))]
mod tests {
    #[cfg(feature = "postgres")]
    use super::*;
    #[cfg(feature = "postgres")]
    use crate::config::Config;
    #[cfg(feature = "postgres")]
    use crate::error::ConfigError;
    #[cfg(feature = "postgres")]
    use crate::state::AppState;
    #[cfg(feature = "postgres")]
    use axum::Router;
    #[cfg(feature = "postgres")]
    use axum::extract::ConnectInfo;
    #[cfg(feature = "postgres")]
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    #[cfg(feature = "postgres")]
    use sqlx::PgPool;
    #[cfg(feature = "postgres")]
    use std::sync::Arc;
    #[cfg(feature = "postgres")]
    use tower::Service;

    #[cfg(feature = "postgres")]
    fn valid_config() -> Config {
        Config {
            database_url: "postgres://localhost/test".into(),
            backend: crate::config::DatabaseBackend::Postgres,
            mongo: None,
            port: 3000,
            allowed_origins: vec!["https://example.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_headers: vec!["Authorization".into()],
            max_connections: 5,
            min_connections: 1,
            base_url: "https://example.com".into(),
            email_dispatch_timeout: std::time::Duration::from_secs(10),
            async_email_dispatch: true,
            outbox_poll_interval: std::time::Duration::from_millis(
                crate::config::DEFAULT_OUTBOX_POLL_INTERVAL_MS,
            ),
            outbox_batch_size: crate::config::DEFAULT_OUTBOX_BATCH_SIZE,
            outbox_max_retries: crate::config::DEFAULT_OUTBOX_MAX_RETRIES,
            outbox_initial_backoff: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_INITIAL_BACKOFF_SECS,
            ),
            outbox_max_backoff: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_MAX_BACKOFF_SECS,
            ),
            outbox_sent_retention: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_SENT_RETENTION_SECS,
            ),
            session: crate::config::SessionConfig::default(),
            rate_limit: crate::config::RateLimitConfig::default(),
            oauth: crate::config::OAuthConfig::default(),
            totp: crate::config::TotpConfig {
                encryption_key: Some("00".repeat(crate::config::TOTP_ENCRYPTION_KEY_BYTES)),
                ..crate::config::TotpConfig::default()
            },
            auth: crate::config::AppConfig {
                // These fixtures build state without an email sender.
                require_email_verification: false,
                ..Default::default()
            },
            trust_proxy_hops: 0,
        }
    }

    #[cfg(feature = "postgres")]
    fn state_with_config(cfg: Config) -> AppState {
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        AppState::with_configs_and_dispatcher(pool, cfg, None).expect("valid test AppState")
    }

    /// Returns the reported `reason`, asserting the failure names the TOTP key setting.
    #[cfg(feature = "postgres")]
    fn totp_key_error_reason<T>(result: Result<T, AppError>) -> &'static str {
        match result {
            Ok(_) => panic!("a config without a usable TOTP key must not build a router"),
            Err(AppError::Config(ConfigError::InvalidValue { field, reason })) => {
                assert_eq!(field, "totp.encryption_key");
                reason
            }
            Err(other) => panic!("expected a totp.encryption_key config error, got {other:?}"),
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_create_router_construction() {
        let cfg = valid_config();

        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        let _router: Router = create_router(state).unwrap();
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn create_router_rejects_absent_totp_encryption_key() {
        let cfg = Config {
            totp: crate::config::TotpConfig::default(),
            ..valid_config()
        };

        assert_eq!(
            totp_key_error_reason(create_router(state_with_config(cfg))),
            "must be set to enable totp"
        );
    }

    #[test]
    #[cfg(feature = "postgres")]
    fn require_totp_key_rejects_blank_key() {
        let cfg = Config {
            totp: crate::config::TotpConfig {
                encryption_key: Some(String::new()),
                ..crate::config::TotpConfig::default()
            },
            ..valid_config()
        };

        assert_eq!(
            totp_key_error_reason(require_totp_key(Some(&cfg))),
            "must be exactly 64 hexadecimal characters"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_with_app_state_rejects_absent_totp_encryption_key() {
        let cfg = Config {
            totp: crate::config::TotpConfig::default(),
            ..valid_config()
        };

        assert_eq!(
            totp_key_error_reason(crate::handler::auth::routes_with_app_state(
                state_with_config(cfg)
            )),
            "must be set to enable totp"
        );
    }

    #[cfg(feature = "postgres")]
    fn handler_state_with_config(cfg: Config) -> crate::handler::auth::AuthHandlerState {
        let state = state_with_config(cfg);
        crate::handler::auth::AuthHandlerState {
            service: Arc::clone(&state.auth_service),
            session_service: Some(Arc::clone(&state.session_service)),
            rate_limiter: Some(Arc::clone(&state.rate_limiter)),
            config: Some(Arc::new(state.config.clone())),
            totp_service: Arc::clone(&state.totp_service),
            totp_routes_mounted: false,
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_with_state_rejects_absent_totp_encryption_key() {
        let cfg = Config {
            totp: crate::config::TotpConfig::default(),
            ..valid_config()
        };

        assert_eq!(
            totp_key_error_reason(crate::handler::auth::routes_with_state(
                handler_state_with_config(cfg)
            )),
            "must be set to enable totp"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_with_state_rejects_a_handler_state_without_config() {
        let mut handler = handler_state_with_config(valid_config());
        handler.config = None;

        assert_eq!(
            totp_key_error_reason(crate::handler::auth::routes_with_state(handler)),
            "must be set to enable totp"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_with_state_rejects_an_invalid_rate_limit_config() {
        let state = state_with_config(valid_config());
        let handler = crate::handler::auth::AuthHandlerState {
            service: Arc::clone(&state.auth_service),
            session_service: Some(Arc::clone(&state.session_service)),
            rate_limiter: None,
            config: Some(Arc::new(Config {
                rate_limit: crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 10,
                    window_secs: 0,
                    login_cooldown_secs: 300,
                },
                ..valid_config()
            })),
            totp_service: Arc::clone(&state.totp_service),
            totp_routes_mounted: false,
        };

        let result = crate::handler::auth::routes_with_state(handler);
        assert!(
            matches!(
                result,
                Err(AppError::Config(ConfigError::InvalidValue {
                    field: "window_secs",
                    ..
                }))
            ),
            "an enabled rate-limit config with a zero window must be rejected"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_with_state_serves_a_keyed_config() {
        let mut router =
            crate::handler::auth::routes_with_state(handler_state_with_config(valid_config()))
                .expect("keyed config builds the auth router");

        let req = Request::builder()
            .uri("/login")
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn totp_routes_rejects_absent_totp_encryption_key() {
        let cfg = Config {
            totp: crate::config::TotpConfig::default(),
            ..valid_config()
        };

        assert_eq!(
            totp_key_error_reason(crate::handler::totp::routes(state_with_config(cfg))),
            "must be set to enable totp"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn totp_routes_serves_a_keyed_config() {
        let mut router = crate::handler::totp::routes(state_with_config(valid_config()))
            .expect("keyed config builds the totp router");

        let req = Request::builder()
            .uri("/totp/verify")
            .method(Method::POST)
            .body(Body::empty())
            .unwrap();

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_router_fallback_returns_not_found_envelope() {
        let cfg = Config {
            allowed_origins: vec![],
            allowed_methods: vec!["GET".into()],
            allowed_headers: vec!["Authorization".into()],
            ..valid_config()
        };

        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        let mut router = create_router(state).unwrap();

        let req = Request::builder()
            .uri("/nonexistent-endpoint")
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_create_router_mounts_session_routes_with_require_auth() {
        let cfg = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        let mut router = create_router(state).unwrap();

        let req = Request::builder()
            .uri("/auth/session")
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_session_mutating_routes_require_auth() {
        let cfg = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        let mut router = create_router(state).unwrap();

        let req = Request::builder()
            .uri("/auth/session/revoke-all")
            .method(Method::POST)
            .body(Body::empty())
            .unwrap();

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_oauth_routes_mounted_under_auth_and_api_auth() {
        let cfg = valid_config();
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        let mut router = create_router(state).unwrap();

        // 1. Canonical /auth/oauth/accounts requires authentication
        let req1 = Request::builder()
            .uri("/auth/oauth/accounts")
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();
        let resp1 = router.call(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::UNAUTHORIZED);

        // 2. Alias /api/auth/oauth/accounts requires authentication
        let req2 = Request::builder()
            .uri("/api/auth/oauth/accounts")
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();
        let resp2 = router.call(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);

        // 3. Unknown provider returns 404
        let req3 = Request::builder()
            .uri("/auth/oauth/unknown_provider")
            .method(Method::POST)
            .body(Body::empty())
            .unwrap();
        let resp3 = router.call(req3).await.unwrap();
        assert_eq!(resp3.status(), StatusCode::NOT_FOUND);
    }

    // Pins the `ConnectInfo<SocketAddr>` extension key the server inserts. `PeerAddr` reads
    // that extension directly (it never goes through axum's `ConnectInfo` extractor), so a
    // wrong key or a missing extension collapses every peer into one bucket and this fails;
    // `MockConnectInfo` is deliberately not used for the same reason.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn router_keys_rate_limits_by_the_connect_info_peer() {
        let cfg = Config {
            rate_limit: crate::config::RateLimitConfig {
                enabled: true,
                max_attempts: 1,
                window_secs: 60,
                login_cooldown_secs: 300,
            },
            ..valid_config()
        };
        assert_eq!(cfg.trust_proxy_hops, 0);
        // Fail fast: default acquire timeout burns the 60s window before call 3.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://localhost/test")
            .unwrap();
        let mut state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        state.rate_limiter = Arc::new(
            crate::ratelimit::RateLimiter::with_config(
                state.config.rate_limit.clone(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        let mut router = create_router(state).unwrap();

        let login = |peer: [u8; 4], email: &'static str| {
            let body = format!(r#"{{"email":"{email}","password":"WrongPass_1!"}}"#);
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header("content-type", "application/json")
                // One spoofed value for every request: if the header outranked the peer,
                // all three would share its bucket.
                .header("x-forwarded-for", "203.0.113.9")
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((peer, 4000))));
            req
        };

        let first = router
            .call(login([10, 0, 0, 1], "first@example.com"))
            .await
            .unwrap();
        assert_ne!(
            first.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the first peer must be admitted"
        );

        let other = router
            .call(login([10, 0, 0, 2], "second@example.com"))
            .await
            .unwrap();
        assert_ne!(
            other.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "a different peer must get its own bucket"
        );

        let again = router
            .call(login([10, 0, 0, 1], "third@example.com"))
            .await
            .unwrap();
        assert_eq!(
            again.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the first peer's bucket must be exhausted"
        );
    }

    #[test]
    fn handler_cors_layer_path_resolves() {
        let _ = crate::handler::cors_layer;
    }

    #[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
    #[test]
    fn handler_route_alias_paths_resolve() {
        let _ = crate::handler::auth_routes;
        let _ = crate::handler::oauth_routes;
        let _ = crate::handler::session_routes;
        let _ = crate::handler::totp_routes;
    }
}

#[cfg(test)]
mod core_tests {
    use super::*;

    fn peer(addr: &str) -> Option<SocketAddr> {
        Some(addr.parse().expect("test peer address"))
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().expect("header value"));
        headers
    }

    fn json_headers(content_type: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            content_type.parse().expect("header value"),
        );
        headers
    }

    #[test]
    fn client_ip_defaults_to_peer_and_ignores_forwarded_header() {
        let headers = forwarded("203.0.113.9");
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000"), 0),
            "10.0.0.1",
            "hops=0 must never read the client-supplied header"
        );
    }

    #[test]
    fn client_ip_ignores_forwarded_header_without_a_peer() {
        let headers = forwarded("203.0.113.9");
        assert_eq!(client_ip(&headers, None, 0), "127.0.0.1");
    }

    #[test]
    fn client_ip_takes_nth_entry_from_the_right() {
        let headers = forwarded("203.0.113.1, 203.0.113.2, 203.0.113.3");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 1), "203.0.113.3");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 2), "203.0.113.2");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 3), "203.0.113.1");
    }

    #[test]
    fn client_ip_reads_every_repeated_forwarded_field_in_order() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "203.0.113.9".parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.4".parse().unwrap());
        // A proxy appended the second field, so only that field is trusted at one hop.
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000"), 1),
            "198.51.100.4"
        );
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 2), "203.0.113.9");
    }

    #[test]
    fn client_ip_falls_back_to_peer_when_list_is_short() {
        let headers = forwarded("203.0.113.1");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 2), "10.0.0.1");
    }

    #[test]
    fn client_ip_falls_back_to_peer_on_unparsable_entry() {
        let headers = forwarded("203.0.113.1, nonsense");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 1), "10.0.0.1");
    }

    #[test]
    fn client_ip_skips_blank_forwarded_entries() {
        let headers = forwarded("203.0.113.1, , 203.0.113.2");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 1), "203.0.113.2");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 2), "203.0.113.1");
    }

    #[test]
    fn client_ip_handles_ipv6() {
        let headers = forwarded("2001:db8::1");
        assert_eq!(client_ip(&headers, None, 1), "2001:db8::1");
        assert_eq!(
            client_ip(&HeaderMap::new(), peer("[2001:db8::2]:4000"), 0),
            "2001:db8::2"
        );
    }

    #[test]
    fn client_ip_ignores_x_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "203.0.113.9".parse().expect("header value"));
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000"), 5), "10.0.0.1");
    }

    #[test]
    fn parse_json_body_accepts_valid_json() {
        let body = br#"{"a":1}"#;
        let value: serde_json::Value =
            parse_json_body(&json_headers("application/json"), body, 64).unwrap();
        assert_eq!(value["a"], 1);
    }

    #[test]
    fn parse_json_body_accepts_exact_limit() {
        let body = br#"{"a":1}"#;
        let value: serde_json::Value =
            parse_json_body(&json_headers("application/json"), body, body.len()).unwrap();
        assert_eq!(value["a"], 1);
    }

    #[test]
    fn parse_json_body_accepts_json_parameters_and_structured_json_types() {
        let body = br#"{"a":1}"#;
        for content_type in [
            "application/json; charset=utf-8",
            "APPLICATION/JSON",
            "application/vnd.api+json",
            "application/cloudevents+json; charset=utf-8",
        ] {
            let value: serde_json::Value = parse_json_body(&json_headers(content_type), body, 64)
                .unwrap_or_else(|err| panic!("{content_type} must be accepted: {err:?}"));
            assert_eq!(value["a"], 1);
        }
    }

    #[test]
    fn parse_json_body_rejects_oversized_payload_with_413() {
        let err = parse_json_body::<serde_json::Value>(
            &json_headers("application/json"),
            br#"{"a":1}"#,
            4,
        )
        .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.response_message(), "Request body too large");
    }

    #[test]
    fn parse_json_body_rejects_malformed_json_with_400() {
        let err =
            parse_json_body::<serde_json::Value>(&json_headers("application/json"), b"{not", 64)
                .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
    }

    #[test]
    fn parse_json_body_rejects_empty_body_with_400() {
        let err = parse_json_body::<serde_json::Value>(&json_headers("application/json"), b"", 64)
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn parse_json_body_rejects_missing_content_type() {
        let err =
            parse_json_body::<serde_json::Value>(&HeaderMap::new(), br#"{"a":1}"#, 64).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
    }

    #[test]
    fn parse_json_body_rejects_non_json_content_types() {
        for content_type in [
            "text/plain",
            "text/json",
            "application/octet-stream",
            "application/+json",
            "application/json-ish",
            "json",
            "application/foo/bar+json",
        ] {
            let err = parse_json_body::<serde_json::Value>(
                &json_headers(content_type),
                br#"{"a":1}"#,
                64,
            )
            .unwrap_err();
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST, "{content_type}");
            assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
        }
    }

    #[test]
    fn parse_json_body_checks_content_type_before_size() {
        let err = parse_json_body::<serde_json::Value>(&json_headers("text/plain"), &[b'x'; 8], 4)
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
    }

    #[test]
    fn parse_json_body_checks_size_before_parsing() {
        let err = parse_json_body::<serde_json::Value>(
            &json_headers("application/json"),
            b"{not json and too long",
            4,
        )
        .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.response_message(), "Request body too large");
    }

    #[test]
    fn payload_too_large_message_matches_error_contract() {
        assert_eq!(
            AppError::PayloadTooLarge.response_message(),
            "Request body too large"
        );
    }

    #[test]
    fn json_body_error_from_status_classifies_413_and_everything_else() {
        assert_eq!(
            JsonBodyError::from_status(StatusCode::PAYLOAD_TOO_LARGE),
            JsonBodyError::PayloadTooLarge
        );
        assert_eq!(
            JsonBodyError::from_status(StatusCode::BAD_REQUEST),
            JsonBodyError::Invalid
        );
        assert_eq!(
            JsonBodyError::from_status(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            JsonBodyError::Invalid
        );
    }

    #[test]
    fn json_body_error_maps_to_wire_error_envelope() {
        let oversized = AppError::from(JsonBodyError::PayloadTooLarge);
        assert_eq!(oversized.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(oversized.response_message(), "Request body too large");

        let invalid = AppError::from(JsonBodyError::Invalid);
        assert_eq!(invalid.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(invalid.response_message(), "Invalid request body");
    }

    #[test]
    fn json_body_error_converts_to_headerless_op_error() {
        let error: OpError = JsonBodyError::Invalid.into();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert!(error.headers.is_empty());
    }

    #[test]
    fn op_error_from_app_error_has_no_headers_and_delegates_status() {
        let error = OpError::from(AppError::NotFound);
        assert_eq!(error.status(), StatusCode::NOT_FOUND);
        assert!(error.headers.is_empty());
    }

    #[test]
    fn op_error_with_header_appends_in_order() {
        let error = OpError::from(AppError::TotpRateLimitExceeded)
            .with_header(http::header::SET_COOKIE, HeaderValue::from_static("a=1"))
            .with_header(http::header::RETRY_AFTER, HeaderValue::from_static("7"));
        assert_eq!(error.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(error.headers.len(), 2);
        assert_eq!(error.headers[0].0, http::header::SET_COOKIE);
        assert_eq!(error.headers[1].0, http::header::RETRY_AFTER);
    }

    struct Unserializable;

    impl Serialize for Unserializable {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("unserializable test value"))
        }
    }

    #[test]
    fn http_reply_json_returns_internal_when_serialization_fails() {
        let err = HttpReply::json(StatusCode::OK, &Unserializable).unwrap_err();
        assert!(matches!(err, AppError::Internal));
    }
}
