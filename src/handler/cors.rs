use http::{
    Method,
    header::{HeaderName, HeaderValue},
};
use std::str::FromStr;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

use crate::{config::Config, error::ConfigError};

/// Framework-neutral CORS policy derived from [`Config`].
///
/// Empty `allowed_origins` denies all cross-origin requests by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsPolicy {
    pub allowed_origins: Vec<HeaderValue>,
    pub allowed_methods: Vec<Method>,
    pub allowed_headers: Vec<HeaderName>,
    pub allow_credentials: bool,
}

impl CorsPolicy {
    /// Parse and validate a [`CorsPolicy`] from the application configuration.
    pub fn from_config(cfg: &Config) -> Result<Self, ConfigError> {
        let mut allowed_origins = Vec::with_capacity(cfg.allowed_origins.len());
        for raw in &cfg.allowed_origins {
            let trimmed = raw.trim();
            if trimmed == "*" {
                continue;
            }
            let val = HeaderValue::from_str(trimmed).map_err(|source| ConfigError::InvalidOrigin {
                value: trimmed.to_string(),
                source,
            })?;
            allowed_origins.push(val);
        }

        let mut allowed_methods = Vec::with_capacity(cfg.allowed_methods.len());
        for raw in &cfg.allowed_methods {
            let trimmed = raw.trim();
            let method =
                Method::from_str(trimmed).map_err(|source| ConfigError::InvalidMethod {
                    value: trimmed.to_string(),
                    source,
                })?;
            allowed_methods.push(method);
        }

        let mut allowed_headers = Vec::with_capacity(cfg.allowed_headers.len());
        for raw in &cfg.allowed_headers {
            let trimmed = raw.trim();
            let header =
                HeaderName::from_str(trimmed).map_err(|source| ConfigError::InvalidHeader {
                    value: trimmed.to_string(),
                    source,
                })?;
            allowed_headers.push(header);
        }

        Ok(Self {
            allowed_origins,
            allowed_methods,
            allowed_headers,
            allow_credentials: true,
        })
    }
}

/// Construct a `CorsLayer` from the application configuration.
///
/// If `cfg.allowed_origins` is empty, cross-origin requests are denied by default
/// using `AllowOrigin::list([])`. Credentials (`allow_credentials(true)`) are enabled
/// for cookie session support.
///
/// Returns an error if any origin, method, or header in `cfg` cannot be parsed.
pub fn cors_layer(cfg: &Config) -> Result<CorsLayer, ConfigError> {
    let policy = CorsPolicy::from_config(cfg)?;
    let allow_origin = if policy.allowed_origins.is_empty() {
        AllowOrigin::list([])
    } else {
        AllowOrigin::list(policy.allowed_origins)
    };

    Ok(CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(AllowMethods::list(policy.allowed_methods))
        .allow_headers(AllowHeaders::list(policy.allowed_headers))
        .allow_credentials(policy.allow_credentials))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
        routing::get,
    };
    use tower::Service;

    fn test_config() -> Config {
        Config {
            database_url: "postgres://localhost/test".into(),
            backend: crate::config::DatabaseBackend::Postgres,
            mongo: None,
            port: 3000,
            allowed_origins: vec!["https://app.example.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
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
            totp: crate::config::TotpConfig::default(),
            auth: Default::default(),
            trust_proxy_hops: 0,
        }
    }

    #[tokio::test]
    async fn test_cors_layer_empty_origins_denies_all() {
        let cfg = Config {
            allowed_origins: vec![],
            ..test_config()
        };

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::GET)
            .header(header::ORIGIN, "https://evil.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_cors_layer_allowed_origin_and_credentials() {
        let cfg = test_config();

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::GET)
            .header(header::ORIGIN, "https://app.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .unwrap(),
            "true"
        );
    }

    #[tokio::test]
    async fn test_cors_layer_preflight() {
        let cfg = test_config();

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::OPTIONS)
            .header(header::ORIGIN, "https://app.example.com")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .unwrap(),
            "true"
        );
    }

    #[tokio::test]
    async fn test_cors_layer_wildcard_origin_filtered_out() {
        let cfg = Config {
            allowed_origins: vec!["*".into(), " * ".into()],
            ..test_config()
        };

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::GET)
            .header(header::ORIGIN, "https://anywhere.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[test]
    fn test_cors_layer_rejects_malformed_origin() {
        let cfg = Config {
            allowed_origins: vec!["invalid\norigin".into()],
            ..test_config()
        };

        assert!(matches!(
            cors_layer(&cfg),
            Err(ConfigError::InvalidOrigin { ref value, .. }) if value == "invalid\norigin"
        ));
    }

    #[test]
    fn test_cors_layer_rejects_malformed_method() {
        let cfg = Config {
            allowed_methods: vec!["INVALID METHOD WITH SPACES".into()],
            ..test_config()
        };

        assert!(matches!(
            cors_layer(&cfg),
            Err(ConfigError::InvalidMethod { ref value, .. }) if value == "INVALID METHOD WITH SPACES"
        ));
    }

    #[tokio::test]
    async fn test_cors_layer_multiple_origins_each_echoed() {
        let cfg = Config {
            allowed_origins: vec![
                "https://app.example.com".into(),
                "https://admin.example.com".into(),
            ],
            ..test_config()
        };

        for origin in &["https://app.example.com", "https://admin.example.com"] {
            let mut app = Router::new()
                .route("/test", get(|| async { "ok" }))
                .layer(cors_layer(&cfg).unwrap());

            let req = Request::builder()
                .uri("/test")
                .method(Method::GET)
                .header(header::ORIGIN, *origin)
                .body(Body::empty())
                .unwrap();

            let resp = app.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .unwrap(),
                *origin
            );
        }
    }

    #[tokio::test]
    async fn test_cors_layer_disallowed_origin_no_allow_header() {
        let cfg = test_config();

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::GET)
            .header(header::ORIGIN, "https://evil.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_cors_layer_whitespace_trimmed_origin_matches() {
        let cfg = Config {
            allowed_origins: vec!["  https://app.example.com  ".into()],
            ..test_config()
        };

        let mut app = Router::new()
            .route("/test", get(|| async { "ok" }))
            .layer(cors_layer(&cfg).unwrap());

        let req = Request::builder()
            .uri("/test")
            .method(Method::GET)
            .header(header::ORIGIN, "https://app.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com"
        );
    }

    #[test]
    fn test_cors_layer_rejects_malformed_header() {
        let cfg = Config {
            allowed_headers: vec!["Invalid Header With Spaces".into()],
            ..test_config()
        };

        assert!(matches!(
            cors_layer(&cfg),
            Err(ConfigError::InvalidHeader { ref value, .. }) if value == "Invalid Header With Spaces"
        ));
    }
}
