use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use metal_auth::{
    AppError,
    config::{
        AppConfig, Config, DatabaseBackend, OAuthConfig, RateLimitConfig, SessionConfig, TotpConfig,
    },
    error::{ConfigError, ErrorCode},
    handler::{
        HttpReply, INVALID_JSON_BODY_MESSAGE, RequestContext, cors::CorsPolicy, parse_json_body,
    },
    middleware::headers::apply_security_headers,
};
use serde::Serialize;

#[derive(Serialize)]
struct SamplePayload<'a> {
    ok: bool,
    message: &'a str,
}

#[test]
fn request_context_preserves_headers_and_peer() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("metal-test/1.0"),
    );
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

    let ctx = RequestContext::new(headers.clone(), Some(peer));
    assert_eq!(ctx.peer, Some(peer));
    assert_eq!(
        ctx.headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        Some("metal-test/1.0")
    );

    let ctx_no_peer = RequestContext::new(headers, None);
    assert!(ctx_no_peer.peer.is_none());
}

#[test]
fn http_reply_builders_set_status_headers_and_body() {
    let empty = HttpReply::empty(StatusCode::NO_CONTENT);
    assert_eq!(empty.status, StatusCode::NO_CONTENT);
    assert!(empty.headers.is_empty());
    assert!(empty.body.is_empty());

    let json_reply = HttpReply::json(
        StatusCode::OK,
        &SamplePayload {
            ok: true,
            message: "created",
        },
    )
    .expect("json serialization");
    assert_eq!(json_reply.status, StatusCode::OK);
    assert!(
        json_reply
            .headers
            .iter()
            .any(|(k, v)| { k == header::CONTENT_TYPE && v == "application/json" })
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_reply.body).expect("valid json body");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["message"], "created");

    let with_hdr =
        json_reply.with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    assert!(
        with_hdr
            .headers
            .iter()
            .any(|(k, v)| { k == header::CACHE_CONTROL && v == "no-store" })
    );

    let redirect = HttpReply::redirect(
        StatusCode::FOUND,
        HeaderValue::from_static("https://example.com/next"),
    );
    assert_eq!(redirect.status, StatusCode::FOUND);
    assert!(
        redirect
            .headers
            .iter()
            .any(|(k, v)| { k == header::LOCATION && v == "https://example.com/next" })
    );
    assert!(redirect.body.is_empty());
}

#[test]
fn app_error_into_http_reply_renders_status_headers_and_envelope() {
    let rate_limited = AppError::RateLimitExceededWithRetry(42).into_http_reply();
    assert_eq!(rate_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rate_limited.body.code, ErrorCode::RateLimitExceeded);
    assert!(
        rate_limited
            .headers
            .iter()
            .any(|(k, v)| { k == header::RETRY_AFTER && v == "42" })
    );

    let unauthorized = AppError::Unauthenticated.into_http_reply();
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthorized.body.code, ErrorCode::Unauthenticated);
    assert!(unauthorized.headers.is_empty());

    let internal = AppError::Internal.into_http_reply();
    assert_eq!(internal.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(internal.body.code, ErrorCode::InternalError);
    assert!(internal.headers.is_empty());
}

#[test]
fn apply_security_headers_sets_baseline_and_no_store_on_auth_paths() {
    let mut headers = HeaderMap::new();
    apply_security_headers(&Method::POST, "/auth/login", &mut headers);

    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

fn base_config() -> Config {
    Config {
        database_url: "postgres://localhost/test".into(),
        backend: DatabaseBackend::Postgres,
        mongo: None,
        port: 3000,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into()],
        allowed_headers: vec!["Authorization".into()],
        max_connections: 5,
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
        session: SessionConfig::default(),
        rate_limit: RateLimitConfig::default(),
        oauth: OAuthConfig::default(),
        totp: TotpConfig::default(),
        auth: AppConfig::default(),
        trust_proxy_hops: 0,
    }
}

fn cors_config(origins: Vec<String>, methods: Vec<String>, headers: Vec<String>) -> Config {
    Config {
        allowed_origins: origins,
        allowed_methods: methods,
        allowed_headers: headers,
        ..base_config()
    }
}

fn json_headers(content_type: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = content_type {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(value).expect("valid content type"),
        );
    }
    headers
}

fn header_values(headers: &[(HeaderName, HeaderValue)], name: HeaderName) -> Vec<&str> {
    headers
        .iter()
        .filter(|(header_name, _)| *header_name == name)
        .filter_map(|(_, value)| value.to_str().ok())
        .collect()
}

#[test]
fn parse_json_body_accepts_valid_and_exact_limit() {
    let headers = json_headers(Some("application/json"));
    let body = br#"{"ok":true}"#;

    let parsed =
        parse_json_body::<serde_json::Value>(&headers, body, body.len()).expect("exact limit");
    assert_eq!(parsed["ok"], true);

    let parsed =
        parse_json_body::<serde_json::Value>(&headers, body, body.len() + 1).expect("under limit");
    assert_eq!(parsed["ok"], true);
}

#[test]
fn parse_json_body_accepts_json_media_type_variants() {
    let body = br#"{"name":"metal"}"#;
    let content_types = [
        "application/json; charset=utf-8",
        "APPLICATION/JSON",
        "application/vnd.api+json",
        "application/cloudevents+json; charset=utf-8",
    ];

    for content_type in content_types {
        let headers = json_headers(Some(content_type));
        let parsed = parse_json_body::<serde_json::Value>(&headers, body, 64)
            .unwrap_or_else(|err| panic!("{content_type} must be accepted: {err:?}"));
        assert_eq!(parsed["name"], "metal");
    }
}

#[test]
fn parse_json_body_rejects_oversized_with_413() {
    let headers = json_headers(Some("application/json"));
    let body = br#"{"ok":true}"#;

    let err = parse_json_body::<serde_json::Value>(&headers, body, body.len() - 1)
        .expect_err("oversized body must fail");
    assert!(matches!(&err, AppError::PayloadTooLarge));
    assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(err.error_code(), ErrorCode::ValidationError);
    assert_eq!(err.response_message(), "Request body too large");
}

#[test]
fn parse_json_body_rejects_malformed_or_empty_with_400() {
    let headers = json_headers(Some("application/json"));

    for body in [&b"{not"[..], &b""[..]] {
        let err = parse_json_body::<serde_json::Value>(&headers, body, 64)
            .expect_err("malformed or empty body must fail");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.error_code(), ErrorCode::ValidationError);
        assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
    }
}

#[test]
fn parse_json_body_rejects_missing_and_non_json_content_type_with_400() {
    let body = br#"{"ok":true}"#;
    let content_types = [
        None,
        Some("text/plain"),
        Some("text/json"),
        Some("application/octet-stream"),
        Some("application/+json"),
        Some("application/json-ish"),
        Some("application/foo/bar+json"),
    ];

    for content_type in content_types {
        let headers = json_headers(content_type);
        let err = parse_json_body::<serde_json::Value>(&headers, body, 64)
            .expect_err("missing or non-json content type must fail");
        assert_eq!(
            err.status_code(),
            StatusCode::BAD_REQUEST,
            "content type {content_type:?} must be a 400"
        );
        assert_eq!(err.error_code(), ErrorCode::ValidationError);
        assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
    }
}

#[test]
fn parse_json_body_orders_content_type_before_size() {
    let headers = json_headers(Some("text/plain"));
    let body = br#"{"ok":true}"#;

    let err = parse_json_body::<serde_json::Value>(&headers, body, 4)
        .expect_err("non-json content type must win over size");
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(err.response_message(), INVALID_JSON_BODY_MESSAGE);
}

#[test]
fn parse_json_body_orders_size_before_parsing() {
    let headers = json_headers(Some("application/json"));
    let body = b"{not";

    let err = parse_json_body::<serde_json::Value>(&headers, body, body.len() - 1)
        .expect_err("oversized malformed body must fail on size");
    assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(err.response_message(), "Request body too large");
}

#[test]
fn app_error_session_variants_render_rfc6750_www_authenticate() {
    let cases = [
        (AppError::SessionNotFound, ErrorCode::SessionNotFound),
        (AppError::SessionExpired, ErrorCode::SessionExpired),
        (AppError::SessionInvalid, ErrorCode::SessionInvalid),
    ];

    for (error, expected_code) in cases {
        let reply = error.into_http_reply();
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body.code, expected_code);
        assert_eq!(reply.body.message, "Session is invalid or has expired");
        assert_eq!(
            header_values(&reply.headers, header::WWW_AUTHENTICATE),
            vec![r#"Bearer realm="metal-auth", error="invalid_token""#]
        );
        assert!(header_values(&reply.headers, header::RETRY_AFTER).is_empty());
    }
}

#[test]
fn app_error_non_session_401_and_rate_limit_headers() {
    for (error, expected_code) in [
        (AppError::Unauthenticated, ErrorCode::Unauthenticated),
        (AppError::InvalidCredentials, ErrorCode::InvalidCredentials),
    ] {
        let reply = error.into_http_reply();
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body.code, expected_code);
        assert!(header_values(&reply.headers, header::WWW_AUTHENTICATE).is_empty());
    }

    let with_retry = AppError::OAuthRateLimitExceeded {
        retry_after: Some(7),
    }
    .into_http_reply();
    assert_eq!(with_retry.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(with_retry.body.code, ErrorCode::OAuthRateLimitExceeded);
    assert_eq!(
        header_values(&with_retry.headers, header::RETRY_AFTER),
        vec!["7"]
    );

    let without_retry = AppError::OAuthRateLimitExceeded { retry_after: None }.into_http_reply();
    assert_eq!(without_retry.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(without_retry.body.code, ErrorCode::OAuthRateLimitExceeded);
    assert!(header_values(&without_retry.headers, header::RETRY_AFTER).is_empty());
}

#[test]
fn cors_policy_from_config_trims_and_filters_wildcards() {
    let cfg = cors_config(
        vec![" https://app.example.com ".into(), "*".into(), " * ".into()],
        vec![" GET ".into(), "POST".into()],
        vec![" Authorization ".into()],
    );

    let policy = CorsPolicy::from_config(&cfg).expect("valid cors policy");
    assert_eq!(policy.allowed_origins.len(), 1);
    assert_eq!(
        policy.allowed_origins[0].to_str().expect("ascii origin"),
        "https://app.example.com"
    );
    assert_eq!(policy.allowed_methods, vec![Method::GET, Method::POST]);
    assert_eq!(
        policy.allowed_headers,
        vec![HeaderName::from_static("authorization")]
    );
    assert!(policy.allow_credentials);
}

#[test]
fn cors_policy_from_config_empty_origins_denies_all() {
    let cfg = cors_config(
        vec![],
        vec![" GET ".into(), "POST".into(), "OPTIONS".into()],
        vec![" Authorization ".into(), "Content-Type".into()],
    );

    let policy = CorsPolicy::from_config(&cfg).expect("valid cors policy");
    assert!(policy.allowed_origins.is_empty());
    assert_eq!(
        policy.allowed_methods,
        vec![Method::GET, Method::POST, Method::OPTIONS]
    );
    assert_eq!(
        policy.allowed_headers,
        vec![
            HeaderName::from_static("authorization"),
            HeaderName::from_static("content-type"),
        ]
    );
    assert!(policy.allow_credentials);
}

#[test]
fn cors_policy_from_config_rejects_invalid_origin_method_header() {
    let invalid_origin = cors_config(
        vec!["invalid\norigin".into()],
        vec!["GET".into()],
        vec!["Authorization".into()],
    );
    match CorsPolicy::from_config(&invalid_origin) {
        Err(ConfigError::InvalidOrigin { ref value, .. }) => {
            assert_eq!(value, "invalid\norigin");
        }
        other => panic!("expected InvalidOrigin, got {other:?}"),
    }

    let invalid_method = cors_config(
        vec!["https://app.example.com".into()],
        vec!["INVALID METHOD".into()],
        vec!["Authorization".into()],
    );
    match CorsPolicy::from_config(&invalid_method) {
        Err(ConfigError::InvalidMethod { ref value, .. }) => {
            assert_eq!(value, "INVALID METHOD");
        }
        other => panic!("expected InvalidMethod, got {other:?}"),
    }

    let invalid_header = cors_config(
        vec!["https://app.example.com".into()],
        vec!["GET".into()],
        vec!["Invalid Header".into()],
    );
    match CorsPolicy::from_config(&invalid_header) {
        Err(ConfigError::InvalidHeader { ref value, .. }) => {
            assert_eq!(value, "Invalid Header");
        }
        other => panic!("expected InvalidHeader, got {other:?}"),
    }
}

#[test]
fn apply_security_headers_sets_full_baseline_on_public_path() {
    let mut headers = HeaderMap::new();
    apply_security_headers(&Method::GET, "/public/data", &mut headers);

    assert_eq!(
        headers
            .get(header::STRICT_TRANSPORT_SECURITY)
            .and_then(|v| v.to_str().ok()),
        Some("max-age=63072000; includeSubDomains; preload")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'self'")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("strict-origin-when-cross-origin")
    );
    assert!(headers.get(header::CACHE_CONTROL).is_none());
    assert!(headers.get(header::PRAGMA).is_none());
}

#[test]
fn apply_security_headers_no_store_on_all_auth_paths_and_methods() {
    let auth_paths = [
        "/auth/login",
        "/auth/session",
        "/auth",
        "/session",
        "/session/refresh",
        "/api/auth",
        "/api/auth/oauth/accounts",
    ];
    for path in auth_paths {
        let mut headers = HeaderMap::new();
        apply_security_headers(&Method::GET, path, &mut headers);
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "{path} must carry no-store"
        );
        assert_eq!(
            headers.get(header::PRAGMA).and_then(|v| v.to_str().ok()),
            Some("no-cache"),
            "{path} must carry no-cache"
        );
    }

    for path in [
        "/authors",
        "/session-recording",
        "/api/authorize",
        "/authish",
    ] {
        let mut headers = HeaderMap::new();
        apply_security_headers(&Method::GET, path, &mut headers);
        assert!(
            headers.get(header::CACHE_CONTROL).is_none(),
            "near-miss {path} must not carry no-store"
        );
        assert!(
            headers.get(header::PRAGMA).is_none(),
            "near-miss {path} must not carry no-cache"
        );
    }
}

#[test]
fn apply_security_headers_options_on_auth_route_skips_no_store() {
    let mut headers = HeaderMap::new();
    apply_security_headers(&Method::OPTIONS, "/auth/login", &mut headers);

    assert_eq!(
        headers
            .get(header::STRICT_TRANSPORT_SECURITY)
            .and_then(|v| v.to_str().ok()),
        Some("max-age=63072000; includeSubDomains; preload")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'self'")
    );
    assert!(headers.get(header::CACHE_CONTROL).is_none());
    assert!(headers.get(header::PRAGMA).is_none());
}

#[test]
fn apply_security_headers_preserves_existing_csp() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
    apply_security_headers(&Method::GET, "/public/data", &mut headers);

    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

#[test]
fn apply_security_headers_overwrites_existing_cache_control_on_auth_get() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
    apply_security_headers(&Method::GET, "/auth/session", &mut headers);

    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get(header::PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
}

#[test]
fn http_reply_with_header_preserves_repeated_set_cookie() {
    let reply = HttpReply::json(
        StatusCode::OK,
        &SamplePayload {
            ok: true,
            message: "created",
        },
    )
    .expect("json serialization")
    .with_header(
        header::SET_COOKIE,
        HeaderValue::from_static("session=abc; Path=/; HttpOnly"),
    )
    .with_header(
        header::SET_COOKIE,
        HeaderValue::from_static("csrf_token=def; Path=/; SameSite=Strict"),
    );

    assert_eq!(
        header_values(&reply.headers, header::SET_COOKIE),
        vec![
            "session=abc; Path=/; HttpOnly",
            "csrf_token=def; Path=/; SameSite=Strict",
        ]
    );
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
mod core_backend_tests {
    use std::sync::Arc;

    use metal_auth::{
        AppState, DatabaseStore, EmailDispatcher, Session,
        middleware::{
            auth::resolve_auth_session,
            csrf::{CsrfOutcome, evaluate_csrf},
        },
    };
    use uuid::Uuid;

    use super::*;

    const BOUND_CSRF_TOKEN: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PLANTED_CSRF_TOKEN: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn backend_config(backend: DatabaseBackend, database_url: &str) -> Config {
        Config {
            database_url: database_url.to_string(),
            backend,
            mongo: None,
            allowed_origins: vec!["https://app.example.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_headers: vec!["Authorization".into()],
            auth: AppConfig {
                argon2_m_cost: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
                // `offline_dispatcher` carries no sender.
                require_email_verification: false,
                ..AppConfig::default()
            },
            rate_limit: RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            },
            ..base_config()
        }
    }

    fn offline_dispatcher() -> Arc<EmailDispatcher> {
        Arc::new(
            EmailDispatcher::new_blocking(None, Duration::from_secs(10))
                .with_base_url("https://example.com"),
        )
    }

    #[cfg(feature = "postgres")]
    async fn backend_test_state() -> AppState {
        let cfg = backend_config(DatabaseBackend::Postgres, "postgres://localhost/test");
        let pool = sqlx::PgPool::connect_lazy(&cfg.database_url).expect("lazy postgres pool");
        let store: Arc<dyn DatabaseStore> = Arc::new(metal_auth::PostgresStore::new(pool));
        AppState::with_configs_dispatcher_and_store(cfg, Some(offline_dispatcher()), store)
            .expect("postgres state")
    }

    #[cfg(all(not(feature = "postgres"), feature = "mysql"))]
    async fn backend_test_state() -> AppState {
        let cfg = backend_config(DatabaseBackend::Mysql, "mysql://localhost/test");
        let pool = sqlx::MySqlPool::connect_lazy(&cfg.database_url).expect("lazy mysql pool");
        let store: Arc<dyn DatabaseStore> = Arc::new(metal_auth::MySqlStore::new(pool));
        AppState::with_configs_dispatcher_and_store(cfg, Some(offline_dispatcher()), store)
            .expect("mysql state")
    }

    #[cfg(all(not(feature = "postgres"), not(feature = "mysql"), feature = "mongodb"))]
    async fn backend_test_state() -> AppState {
        let db_name = "test_db";
        let allow_non_transactional_standalone = false;
        let mut cfg = backend_config(
            DatabaseBackend::Mongodb,
            "mongodb://localhost:27017/test_db",
        );
        cfg.mongo = Some(metal_auth::config::MongoConfig {
            database_name: db_name.to_string(),
            allow_non_transactional_standalone,
        });
        let options = mongodb::options::ClientOptions::parse(&cfg.database_url)
            .await
            .expect("parse-only mongo options");
        let client = mongodb::Client::with_options(options).expect("lazy mongo client");
        let store: Arc<dyn DatabaseStore> = Arc::new(metal_auth::MongoStore::new(
            client,
            db_name,
            false,
            allow_non_transactional_standalone,
        ));
        AppState::with_configs_dispatcher_and_store(cfg, Some(offline_dispatcher()), store)
            .expect("mongo state")
    }

    fn session_with_csrf(csrf_token: Option<&str>) -> Session {
        let now = chrono::Utc::now();
        Session {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            token_hash: "a".repeat(64),
            created_at: now,
            last_active_at: now,
            absolute_expires_at: now + chrono::Duration::hours(1),
            session_type: "cookie".to_string(),
            csrf_token: csrf_token.map(str::to_string),
        }
    }

    fn request_headers(cookies: &[(&str, &str)], csrf_header: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if !cookies.is_empty() {
            let cookie = cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.insert(
                header::COOKIE,
                HeaderValue::from_str(&cookie).expect("valid cookie header"),
            );
        }
        if let Some(token) = csrf_header {
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(token).expect("valid csrf header"),
            );
        }
        headers
    }

    async fn evaluate_bound(
        state: &AppState,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        csrf_token: Option<&str>,
    ) -> Result<CsrfOutcome, AppError> {
        evaluate_csrf(
            state,
            method,
            path,
            headers,
            Some(session_with_csrf(csrf_token)),
        )
        .await
    }

    #[tokio::test]
    async fn evaluate_csrf_bearer_without_session_cookie_bypasses() {
        let state = backend_test_state().await;
        let mut headers =
            request_headers(&[("csrf_token", BOUND_CSRF_TOKEN)], Some(BOUND_CSRF_TOKEN));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer token"),
        );

        let outcome = evaluate_bound(
            &state,
            &Method::POST,
            "/upload",
            &headers,
            Some(BOUND_CSRF_TOKEN),
        )
        .await
        .expect("bearer bypass");
        assert!(outcome.bound_session.is_none());
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_apple_callback_post_bypasses_with_session_cookie() {
        let state = backend_test_state().await;
        let headers = request_headers(&[("sid", "session_value")], None);

        for path in [
            "/auth/oauth/apple/callback",
            "/oauth/apple/callback",
            "/api/auth/oauth/apple/callback",
        ] {
            let outcome = evaluate_csrf(&state, &Method::POST, path, &headers, None)
                .await
                .unwrap_or_else(|err| panic!("{path} must bypass CSRF: {err:?}"));
            assert!(outcome.bound_session.is_none());
            assert!(outcome.repair_cookie.is_none());
        }
    }

    #[tokio::test]
    async fn evaluate_csrf_anonymous_post_without_cookies_passes() {
        let state = backend_test_state().await;
        let outcome = evaluate_csrf(&state, &Method::POST, "/public", &HeaderMap::new(), None)
            .await
            .expect("anonymous post without cookies");
        assert!(outcome.bound_session.is_none());
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_safe_get_without_session_issues_no_repair() {
        let state = backend_test_state().await;
        let outcome = evaluate_csrf(&state, &Method::GET, "/me", &HeaderMap::new(), None)
            .await
            .expect("safe get without session");
        assert!(outcome.bound_session.is_none());
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_safe_get_repairs_missing_or_stale_cookie() {
        let state = backend_test_state().await;
        let missing_headers = request_headers(&[("sid", "session_value")], None);
        let outcome = evaluate_bound(
            &state,
            &Method::GET,
            "/me",
            &missing_headers,
            Some(BOUND_CSRF_TOKEN),
        )
        .await
        .expect("missing csrf cookie repair");
        assert!(outcome.bound_session.is_none());
        let repair = outcome
            .repair_cookie
            .expect("missing csrf cookie must repair")
            .to_str()
            .expect("ascii repair cookie")
            .to_string();
        assert!(repair.starts_with(&format!("csrf_token={BOUND_CSRF_TOKEN}")));
        assert!(repair.contains("SameSite=Strict"));
        assert!(!repair.contains("HttpOnly"));

        let stale_headers = request_headers(
            &[("sid", "session_value"), ("csrf_token", PLANTED_CSRF_TOKEN)],
            None,
        );
        let outcome = evaluate_bound(
            &state,
            &Method::GET,
            "/me",
            &stale_headers,
            Some(BOUND_CSRF_TOKEN),
        )
        .await
        .expect("stale csrf cookie repair");
        assert!(outcome.bound_session.is_none());
        let repair = outcome
            .repair_cookie
            .expect("stale csrf cookie must repair")
            .to_str()
            .expect("ascii repair cookie")
            .to_string();
        assert!(repair.starts_with(&format!("csrf_token={BOUND_CSRF_TOKEN}")));
        assert!(!repair.contains(PLANTED_CSRF_TOKEN));
        assert!(repair.contains("SameSite=Strict"));
        assert!(!repair.contains("HttpOnly"));
    }

    #[tokio::test]
    async fn evaluate_csrf_safe_get_matching_cookie_does_not_repair() {
        let state = backend_test_state().await;
        let headers = request_headers(
            &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
            None,
        );

        let outcome = evaluate_bound(
            &state,
            &Method::GET,
            "/me",
            &headers,
            Some(BOUND_CSRF_TOKEN),
        )
        .await
        .expect("matching csrf cookie");
        assert!(outcome.bound_session.is_none());
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_bound_session_none_does_not_repair_on_safe_get() {
        let state = backend_test_state().await;
        let headers = request_headers(&[("sid", "session_value")], None);

        let outcome = evaluate_bound(&state, &Method::GET, "/me", &headers, None)
            .await
            .expect("bound session without csrf token");
        assert!(outcome.bound_session.is_none());
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_matching_pair_returns_bound_session() {
        let state = backend_test_state().await;
        let headers = request_headers(
            &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
            Some(BOUND_CSRF_TOKEN),
        );
        let session = session_with_csrf(Some(BOUND_CSRF_TOKEN));
        let expected_id = session.id;
        let expected_user_id = session.user_id;

        let outcome = evaluate_csrf(&state, &Method::POST, "/me", &headers, Some(session))
            .await
            .expect("matching csrf pair");
        let bound = outcome.bound_session.expect("bound session");
        assert_eq!(bound.id, expected_id);
        assert_eq!(bound.user_id, expected_user_id);
        assert_eq!(bound.csrf_token.as_deref(), Some(BOUND_CSRF_TOKEN));
        assert!(outcome.repair_cookie.is_none());
    }

    #[tokio::test]
    async fn evaluate_csrf_missing_pair_rejects_csrf_token_missing() {
        let state = backend_test_state().await;
        let cases = [
            request_headers(&[("sid", "session_value")], None),
            request_headers(
                &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
                None,
            ),
            request_headers(&[("sid", "session_value")], Some(BOUND_CSRF_TOKEN)),
            request_headers(&[("sid", "session_value"), ("csrf_token", "")], Some("")),
            request_headers(
                &[("sid", "session_value"), ("csrf_token", "   ")],
                Some("   "),
            ),
        ];

        for headers in cases {
            let result = evaluate_bound(
                &state,
                &Method::POST,
                "/me",
                &headers,
                Some(BOUND_CSRF_TOKEN),
            )
            .await;
            let Err(err) = result else {
                panic!("incomplete csrf pair must fail");
            };
            assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
            assert_eq!(err.error_code(), ErrorCode::CsrfTokenMissing);
            assert!(matches!(err, AppError::CsrfTokenMissing));
        }
    }

    #[tokio::test]
    async fn evaluate_csrf_mismatched_pair_rejects_csrf_token_invalid() {
        let state = backend_test_state().await;
        let cases = [
            request_headers(
                &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
                Some(PLANTED_CSRF_TOKEN),
            ),
            request_headers(
                &[("sid", "session_value"), ("csrf_token", PLANTED_CSRF_TOKEN)],
                Some(BOUND_CSRF_TOKEN),
            ),
            request_headers(
                &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
                Some("short"),
            ),
            request_headers(
                &[("sid", "session_value"), ("csrf_token", "short")],
                Some("short"),
            ),
        ];

        for headers in cases {
            let result = evaluate_bound(
                &state,
                &Method::POST,
                "/me",
                &headers,
                Some(BOUND_CSRF_TOKEN),
            )
            .await;
            let Err(err) = result else {
                panic!("mismatched csrf pair must fail");
            };
            assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
            assert_eq!(err.error_code(), ErrorCode::CsrfTokenInvalid);
            assert!(matches!(err, AppError::CsrfTokenInvalid));
        }
    }

    #[tokio::test]
    async fn evaluate_csrf_unbound_session_rejects_matching_pair() {
        let state = backend_test_state().await;
        let headers = request_headers(
            &[("sid", "session_value"), ("csrf_token", BOUND_CSRF_TOKEN)],
            Some(BOUND_CSRF_TOKEN),
        );

        let result = evaluate_bound(&state, &Method::POST, "/me", &headers, None).await;
        let Err(err) = result else {
            panic!("unbound session must reject a matching csrf pair");
        };
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(err.error_code(), ErrorCode::CsrfTokenInvalid);
        assert!(matches!(err, AppError::CsrfTokenInvalid));
    }

    #[tokio::test]
    async fn resolve_auth_session_missing_credentials_returns_session_not_found() {
        let state = backend_test_state().await;

        let Err(err) = resolve_auth_session(&state, &HeaderMap::new()).await else {
            panic!("missing credentials must fail");
        };
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(err.error_code(), ErrorCode::SessionNotFound);
        assert!(matches!(err, AppError::SessionNotFound));

        for raw in ["Bearer ", ""] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(raw).expect("valid authorization header"),
            );
            let Err(err) = resolve_auth_session(&state, &headers).await else {
                panic!("empty credentials must fail");
            };
            assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
            assert_eq!(err.error_code(), ErrorCode::SessionNotFound);
            assert!(matches!(err, AppError::SessionNotFound));
        }
    }
}
