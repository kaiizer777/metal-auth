use std::net::{IpAddr, SocketAddr};

use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower_http::trace::TraceLayer;

use crate::{
    config::Config,
    error::{AppError, ConfigError},
    middleware::security_headers_middleware,
    state::AppState,
};

pub mod auth;
pub mod cors;
pub mod oauth;
pub mod session;
pub mod totp;

pub use auth::routes as auth_routes;
pub use cors::cors_layer;
pub use oauth::routes as oauth_routes;
pub use session::routes as session_routes;
pub use totp::routes as totp_routes;

async fn fallback_not_found() -> AppError {
    AppError::NotFound
}

/// Socket peer address of the current request, if the server provides connect info.
///
/// Populated by `into_make_service_with_connect_info::<SocketAddr>()`. Never rejects:
/// a router mounted without connect info yields `None`, so the caller falls back
/// instead of failing the request.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for PeerAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}

/// Client address for audit logs and rate-limit keys.
///
/// The socket peer is the only source a client cannot forge, so it wins unless
/// `trust_proxy_hops > 0`. In that case every `X-Forwarded-For` field is read as one
/// comma-separated list in header order and its Nth entry from the right is used (each
/// trusted proxy appends one entry); a short list or a value that does not parse falls
/// back to the peer. `X-Real-IP` is never consulted. Missing both yields `None`; callers
/// that need a key collapse to `127.0.0.1`.
pub(crate) fn resolve_client_ip(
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
/// [`COLLAPSED_CLIENT_IP`] when neither a peer nor a trusted forwarded entry exists.
pub(crate) fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_hops: u8,
) -> String {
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
        let vec = serde_json::to_vec(value).map_err(|_| AppError::Internal)?;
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

impl IntoResponse for HttpReply {
    fn into_response(self) -> Response {
        let mut response = (self.status, self.body).into_response();
        let headers = response.headers_mut();
        for (name, value) in self.headers {
            headers.append(name, value);
        }
        response
    }
}

/// Framework-neutral route descriptor for endpoint registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub method: http::Method,
    pub path: &'static str,
}

/// Parse a JSON body with an explicit byte-size limit, preserving 413/400 semantics.
pub fn parse_json_body<T: DeserializeOwned>(
    body: &[u8],
    max_bytes: usize,
) -> Result<T, AppError> {
    if body.len() > max_bytes {
        return Err(AppError::PayloadTooLarge);
    }
    serde_json::from_slice(body)
        .map_err(|_| AppError::ValidationError("invalid JSON request body".into()))
}

/// Refuse a config whose TOTP encryption key is absent or unusable.
///
/// Minting a challenge needs no key, but verifying one decrypts the stored secret, so a
/// keyless router issues challenges it can never redeem. `None` (no config at all) can be
/// proved just as little, so it is refused the same way. Fail at construction instead.
pub(crate) fn require_totp_key(config: Option<&Config>) -> Result<(), AppError> {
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

pub fn create_router(state: AppState) -> Result<Router, AppError> {
    // `AppState` fields are public, so validate here too: no router is served from a
    // config that failed validation.
    state.config.validate().map_err(AppError::Config)?;
    require_totp_key(Some(&state.config))?;
    let cors = cors_layer(&state.config)?;

    let oauth_router = oauth::routes(state.clone());
    let auth_router = auth::routes_with_app_state(state.clone())?
        .merge(session::routes(state.clone()))
        .merge(totp::routes(state.clone())?)
        .merge(oauth_router.clone());

    Ok(Router::new()
        .nest("/auth", auth_router)
        .nest("/api/auth", oauth_router)
        .fallback(fallback_not_found)
        .layer(cors)
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    uri = %request.uri().path(),
                    version = ?request.version(),
                )
            },
        )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "postgres")]
    use crate::config::Config;
    #[cfg(feature = "postgres")]
    use crate::error::ConfigError;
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
            auth: Default::default(),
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

    fn peer(addr: &str) -> PeerAddr {
        PeerAddr(Some(addr.parse().expect("test peer address")))
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().expect("header value"));
        headers
    }

    #[test]
    fn client_ip_defaults_to_peer_and_ignores_forwarded_header() {
        let headers = forwarded("203.0.113.9");
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 0),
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
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 1),
            "203.0.113.3"
        );
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 2),
            "203.0.113.2"
        );
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 3),
            "203.0.113.1"
        );
    }

    #[test]
    fn client_ip_reads_every_repeated_forwarded_field_in_order() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "203.0.113.9".parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.4".parse().unwrap());
        // A proxy appended the second field, so only that field is trusted at one hop.
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 1),
            "198.51.100.4"
        );
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 2),
            "203.0.113.9"
        );
    }

    #[test]
    fn client_ip_falls_back_to_peer_when_list_is_short() {
        let headers = forwarded("203.0.113.1");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000").0, 2), "10.0.0.1");
    }

    #[test]
    fn client_ip_falls_back_to_peer_on_unparsable_entry() {
        let headers = forwarded("203.0.113.1, nonsense");
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000").0, 1), "10.0.0.1");
    }

    #[test]
    fn client_ip_skips_blank_forwarded_entries() {
        let headers = forwarded("203.0.113.1, , 203.0.113.2");
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 1),
            "203.0.113.2"
        );
        assert_eq!(
            client_ip(&headers, peer("10.0.0.1:4000").0, 2),
            "203.0.113.1"
        );
    }

    #[test]
    fn client_ip_handles_ipv6() {
        let headers = forwarded("2001:db8::1");
        assert_eq!(client_ip(&headers, None, 1), "2001:db8::1");
        assert_eq!(
            client_ip(&HeaderMap::new(), peer("[2001:db8::2]:4000").0, 0),
            "2001:db8::2"
        );
    }

    #[test]
    fn client_ip_ignores_x_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "203.0.113.9".parse().expect("header value"));
        assert_eq!(client_ip(&headers, peer("10.0.0.1:4000").0, 5), "10.0.0.1");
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
    fn parse_json_body_rejects_oversized_payload_with_413() {
        let err = parse_json_body::<serde_json::Value>(br#"{"a":1}"#, 4).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
