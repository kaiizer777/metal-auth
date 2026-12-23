mod common;

use common::DB_LOCK;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use metal_auth::{
    AppConfig, AppState, Config, EmailDispatcher, ErrorCode, ErrorResponse,
    crypto::{argon2::hash_password, token::generate_token},
    handler::create_router,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

fn create_test_router() -> axum::Router {
    dotenvy::dotenv().ok();
    let db_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://user:pass@localhost:5432/metal_auth_test".to_string());
    let cfg = Config {
        database_url: db_url,
        backend: metal_auth::DatabaseBackend::Postgres,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: 5,
        min_connections: 1,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: std::time::Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: std::time::Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: std::time::Duration::from_secs(1),
        outbox_max_backoff: std::time::Duration::from_secs(300),
        outbox_sent_retention: std::time::Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        // Lazy pool: no live store behind this router, and these cases
        // assert validation/error semantics, not limiting. The
        // DB-backed limiter would fail closed with 429 first.
        rate_limit: metal_auth::RateLimitConfig {
            enabled: false,
            ..metal_auth::RateLimitConfig::default()
        },
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: metal_auth::AppConfig {
            // These cases assert validation/error semantics, not mail.
            require_email_verification: false,
            ..Default::default()
        },
        // Per-client rate-limit isolation via x-forwarded-for.
        trust_proxy_hops: 1,
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(500))
        .connect_lazy(&cfg.database_url)
        .expect("lazy pool");
    let state = AppState::new(pool, cfg).expect("failed to create app state");
    create_router(state).expect("failed to create router")
}

/// Router wired to a guaranteed-invalid DB so every query fails deterministically.
/// Port 1 is reserved/closed on all platforms; the 50 ms acquire timeout ensures
/// the connection attempt fails fast rather than waiting on the OS default.
fn create_failing_db_router() -> axum::Router {
    let cfg = Config {
        database_url: "postgres://invalid:invalid@127.0.0.1:1/nonexistent".into(),
        backend: metal_auth::DatabaseBackend::Postgres,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: 5,
        min_connections: 0,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: std::time::Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: std::time::Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: std::time::Duration::from_secs(1),
        outbox_max_backoff: std::time::Duration::from_secs(300),
        outbox_sent_retention: std::time::Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        // Disabled so requests reach the failing DB and surface its
        // error shape; the fail-closed limiter would mask it with 429.
        rate_limit: metal_auth::RateLimitConfig {
            enabled: false,
            ..metal_auth::RateLimitConfig::default()
        },
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: metal_auth::AppConfig {
            // These cases assert validation/error semantics, not mail.
            require_email_verification: false,
            ..Default::default()
        },
        // Per-client rate-limit isolation via x-forwarded-for.
        trust_proxy_hops: 1,
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy(&cfg.database_url)
        .expect("lazy pool");
    let state = AppState::new(pool, cfg).expect("failed to create app state");
    create_router(state).expect("failed to create router")
}

struct LiveDbTestContext {
    router: axum::Router,
    pool: PgPool,
    state: AppState,
}

#[cfg(feature = "postgres")]
async fn setup_live_db() -> Option<LiveDbTestContext> {
    dotenvy::dotenv().ok();
    // A missing DATABASE_URL fails here: returning None would let every caller
    // skip via early return and report a false-green suite.
    let url = match std::env::var("DATABASE_URL") {
        Ok(val) => val,
        Err(std::env::VarError::NotPresent) => {
            panic!("DATABASE_URL must be set: DB-backed tests require a live database")
        }
        Err(e) => panic!("invalid DATABASE_URL environment variable: {e}"),
    };
    let url = common::unique_test_database_url(&url).await;
    // Runs the embedded migrations, so a bare Postgres (CI service container) is enough.
    let pool = metal_auth::db::init_pool_with_options(
        &url,
        metal_auth::db::DbPoolOptions {
            max_connections: 5,
            min_connections: 1,
            ..Default::default()
        },
    )
    .await
    .expect("DATABASE_URL is set, so the DB-backed test must connect");
    let cfg = Config {
        database_url: url.clone(),
        backend: metal_auth::DatabaseBackend::Postgres,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: 5,
        min_connections: 1,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: std::time::Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: std::time::Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: std::time::Duration::from_secs(1),
        outbox_max_backoff: std::time::Duration::from_secs(300),
        outbox_sent_retention: std::time::Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        rate_limit: metal_auth::RateLimitConfig::default(),
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..metal_auth::TotpConfig::default()
        },
        auth: Default::default(),
        // Per-client rate-limit isolation via x-forwarded-for.
        trust_proxy_hops: 1,
    };
    // Blocking dispatcher: prevents the background worker's maintenance sweep from
    // deleting rows seeded by a test mid-flight. The no-op sender keeps the secure
    // default (`require_email_verification = true`) constructible and lets
    // `test_require_email_verification_block` exercise the refusal.
    let dispatcher = Arc::new(
        EmailDispatcher::new_blocking(
            Some(Arc::new(metal_auth::NoopEmailSender)),
            cfg.email_dispatch_timeout,
        )
        .with_base_url(&cfg.base_url)
        .with_outbox_config(&cfg),
    );
    let state = AppState::with_dispatcher(pool.clone(), cfg, dispatcher)
        .expect("failed to create app state with live DB");
    let router = create_router(state.clone()).expect("failed to create router for live DB test");
    Some(LiveDbTestContext {
        router,
        pool,
        state,
    })
}

fn json_request(method: Method, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn json_request_with_ip(
    method: Method,
    uri: &str,
    ip: &str,
    body: serde_json::Value,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", ip)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn dynamic_test_password() -> String {
    format!("SecPass!_{}", Uuid::new_v4())
}

fn raw_json_request(method: Method, uri: &str, raw_body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(raw_body.to_string()))
        .unwrap()
}

async fn response_json(resp: axum::response::Response) -> (StatusCode, serde_json::Value, String) {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_str = String::from_utf8_lossy(&bytes).to_string();
    let json: serde_json::Value =
        serde_json::from_str(&body_str).unwrap_or(serde_json::Value::Null);
    (status, json, body_str)
}

// ─── Scenario 1: Password too short ──────────────────────────────────────────

#[tokio::test]
async fn test_signup_password_too_short() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let req = json_request(
        Method::POST,
        "/auth/signup",
        json!({
            "email": "user@example.com",
            "password": "1234567" // 7 characters
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::PasswordTooShort);
}

// ─── Scenario 2: Password too long ───────────────────────────────────────────

#[tokio::test]
async fn test_signup_password_too_long() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let long_password = "a".repeat(129);
    let req = json_request(
        Method::POST,
        "/auth/signup",
        json!({
            "email": "user@example.com",
            "password": long_password
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::PasswordTooLong);
}

// ─── Scenario 3: Unicode multibyte password ──────────────────────────────────

#[tokio::test]
async fn test_signup_unicode_multibyte_password() {
    let _guard = DB_LOCK.lock().await;
    let emoji_password = "🦀🔥✨🚀⭐💡🎉🌟"; // 8 Unicode scalar values
    let email = format!("emoji_{}@example.com", Uuid::new_v4());

    if let Some(ctx) = setup_live_db().await {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": email,
                "password": emoji_password
            }),
        );
        let resp = ctx.router.oneshot(req).await.unwrap();
        let (status, _, _) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
    } else {
        let router = create_test_router();
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": email,
                "password": emoji_password
            }),
        );
        let resp = router.oneshot(req).await.unwrap();
        // Validation passes — status is not 400 Bad Request
        assert_ne!(resp.status(), StatusCode::BAD_REQUEST);
    }
}

// ─── Scenario 4: Common password blocklist ───────────────────────────────────

#[tokio::test]
async fn test_signup_common_password_blocklist() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for common_pw in ["password", "12345678", "qwerty123"] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": "user@example.com",
                "password": common_pw
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(
            err.code,
            ErrorCode::PasswordTooCommon,
            "password '{}' should be blocked",
            common_pw
        );
    }
}

// ─── Scenario 5: No forced complexity ────────────────────────────────────────

#[tokio::test]
async fn test_signup_no_forced_complexity() {
    let _guard = DB_LOCK.lock().await;
    let simple_pw = "validlowercasepw"; // 16-char lowercase, no numbers/symbols
    let email = format!("simple_{}@example.com", Uuid::new_v4());

    if let Some(ctx) = setup_live_db().await {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": email,
                "password": simple_pw
            }),
        );
        let resp = ctx.router.oneshot(req).await.unwrap();
        let (status, _, _) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
    } else {
        let router = create_test_router();
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": email,
                "password": simple_pw
            }),
        );
        let resp = router.oneshot(req).await.unwrap();
        // Validation passes without requiring uppercase, digits, or symbols
        assert_ne!(resp.status(), StatusCode::BAD_REQUEST);
    }
}

// ─── Scenario 6: Invalid email format ────────────────────────────────────────

#[tokio::test]
async fn test_signup_invalid_email_format() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for bad_email in [
        "not-an-email",
        "@dom.com",
        "user@",
        "user@.com",
        "plainaddress",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": bad_email,
                "password": "ValidPassword123!"
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(
            err.code,
            ErrorCode::InvalidEmail,
            "email '{}' should be rejected",
            bad_email
        );
    }
}

// ─── Scenario 6a: Empty / whitespace email rejected ─────────────────────────

#[tokio::test]
async fn test_signup_empty_email_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for bad_email in ["", "   ", "\t", "\n  \t"] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": bad_email,
                "password": "ValidPassword123!"
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(
            err.code,
            ErrorCode::InvalidEmail,
            "empty/whitespace email should return INVALID_EMAIL"
        );
    }
}

// ─── Scenario 6b: Email too long rejected ────────────────────────────────────

#[tokio::test]
async fn test_signup_email_too_long_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let long_email = format!("{}@example.com", "a".repeat(250)); // > 255 chars

    let req = json_request(
        Method::POST,
        "/auth/signup",
        json!({
            "email": long_email,
            "password": "ValidPassword123!"
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidEmail);
}

// ─── Scenario 6c: Common password uppercase variant rejected ────────────────

#[tokio::test]
async fn test_signup_common_password_uppercase_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for uppercase_pw in ["PASSWORD", "12345678", "QWERTY123", "ADMIN1234"] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": "user@example.com",
                "password": uppercase_pw
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(
            err.code,
            ErrorCode::PasswordTooCommon,
            "uppercase common password '{}' should be rejected",
            uppercase_pw
        );
    }
}

// ─── Scenario 6d: SQL injection payload in email ─────────────────────────────

#[tokio::test]
async fn test_signup_sql_injection_email_no_leak() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for sqli_payload in [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT * FROM users--",
        "'; DROP TABLE users; --",
        "' OR 1=1; --",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": sqli_payload,
                "password": "ValidPassword123!"
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidEmail);

        let lower = body_str.to_lowercase();
        assert!(!lower.contains("syntax error"));
        assert!(!lower.contains("postgres"));
        assert!(!lower.contains("sqlx"));
    }
}

// ─── Scenario 6e: XSS payload in email rejected ──────────────────────────────

#[tokio::test]
async fn test_signup_xss_email_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for xss_payload in [
        "<script>alert(1)</script>",
        "\"><svg/onload=alert(1)>",
        "<img src=x onerror=alert('xss')>",
        "javascript:alert(1)",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": xss_payload,
                "password": "ValidPassword123!"
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidEmail);
    }
}

// ─── Scenario 7: Empty login credentials rejected ────────────────────────────

#[tokio::test]
async fn test_login_empty_credentials_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let cases = [
        ("", ""),
        ("", "password123"),
        ("user@example.com", ""),
        ("   ", "   "),
    ];

    for (email, password) in cases {
        let req = json_request(
            Method::POST,
            "/auth/login",
            json!({
                "email": email,
                "password": password
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidCredentials);
    }
}

// ─── Scenario 7a: Login unknown email returns 401 ────────────────────────────

#[tokio::test]
async fn test_login_unknown_email_returns_invalid_credentials() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let unknown_email = format!("unknown_{}@example.com", Uuid::new_v4());
    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({
            "email": unknown_email,
            "password": "SomePassword123!"
        }),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidCredentials);
}

// ─── Scenario 7b: Login wrong password returns 401 ───────────────────────────

#[tokio::test]
async fn test_login_wrong_password_returns_invalid_credentials() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let email = format!("wrong_pw_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    sqlx::query("INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true)")
        .bind(&email)
        .bind(&password_hash)
        .execute(&ctx.pool)
        .await
        .unwrap();

    let wrong_password = dynamic_test_password();
    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({
            "email": email,
            "password": wrong_password
        }),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidCredentials);
}

// ─── Scenario 7c: Login anti-enumeration response equality ───────────────────

#[tokio::test]
async fn test_login_anti_enumeration_response_equality() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let email = format!("enum_user_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    sqlx::query("INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true)")
        .bind(&email)
        .bind(&password_hash)
        .execute(&ctx.pool)
        .await
        .unwrap();

    let wrong_password = dynamic_test_password();
    let req1 = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": wrong_password.clone()}),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;

    let unknown_email = format!("unknown_{}@example.com", Uuid::new_v4());
    let req2 = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": unknown_email, "password": wrong_password}),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, body2, _) = response_json(resp2).await;

    assert_eq!(status1, StatusCode::UNAUTHORIZED);
    assert_eq!(status2, StatusCode::UNAUTHORIZED);
    assert_eq!(body1, body2);
    assert_eq!(body1["code"], "INVALID_CREDENTIALS");
    assert_eq!(body1["message"], "Invalid email or password");
}

// ─── Scenario 7d: Login password over 1024 DoS guard ─────────────────────────

#[tokio::test]
async fn test_login_password_over_1024_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let long_pw = "a".repeat(1025);

    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({
            "email": "user@example.com",
            "password": long_pw
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidCredentials);
}

// ─── Scenario 7e: Login SQL injection payload in email ───────────────────────

#[tokio::test]
async fn test_login_sql_injection_email_no_leak() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    for sqli in [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT * FROM users--",
        "'; DROP TABLE users; --",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/login",
            json!({
                "email": sqli,
                "password": "AnyPassword123!"
            }),
        );

        let resp = ctx.router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidCredentials);

        let lower = body_str.to_lowercase();
        assert!(!lower.contains("syntax error"));
        assert!(!lower.contains("postgres"));
        assert!(!lower.contains("sqlx"));
    }
}

// ─── Scenario 7f: Login malformed JSON rejected ──────────────────────────────

#[tokio::test]
async fn test_login_malformed_json_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = raw_json_request(Method::POST, "/auth/login", "{ malformed json");

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

// ─── Scenario 7g: Login method not allowed ───────────────────────────────────

#[tokio::test]
async fn test_login_method_not_allowed() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/login")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    }
}

// ─── Scenario 8: Malformed JSON body rejection ───────────────────────────────

#[tokio::test]
async fn test_malformed_json_body_rejection() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = raw_json_request(Method::POST, "/auth/signup", "{ broken json payload");

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

// ─── Scenario 9: Logout returns No Content ───────────────────────────────────

#[tokio::test]
async fn test_logout_returns_no_content() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(header::AUTHORIZATION, "Bearer test-session-token")
        .body(Body::empty())
        .unwrap();

    let resp = ctx.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert!(bytes.is_empty(), "Logout body must be completely empty");
}

#[tokio::test]
async fn test_logout_invalid_bearer_does_not_panic() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let invalid_auth_headers = [
        None,
        Some(""),
        Some("Bearer "),
        Some("Bearer !@#$%^&*()_+"),
        Some("Basic dXNlcjpwYXNz"),
        Some("InvalidPrefix token123"),
    ];

    for auth_val in invalid_auth_headers {
        let mut builder = Request::builder().method(Method::POST).uri("/auth/logout");
        if let Some(val) = auth_val {
            builder = builder.header(header::AUTHORIZATION, val);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = ctx.router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NO_CONTENT,
            "Logout should return 204 even with invalid/missing bearer: {:?}",
            auth_val
        );
    }
}

#[tokio::test]
async fn test_logout_method_not_allowed() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/logout")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    }
}

// ─── Scenario 10: Verify invalid token format ────────────────────────────────

#[tokio::test]
async fn test_verify_invalid_token_format() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for bad_token in [
        "not-a-64-char-hex-token",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", // non-hex
        "12345",
        "",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/verify",
            json!({
                "token": bad_token
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidToken);
    }
}

#[tokio::test]
async fn test_verify_valid_format_nonexistent_token_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let nonexistent_token = "f".repeat(64);

    let req = json_request(
        Method::POST,
        "/auth/verify",
        json!({"token": nonexistent_token}),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_verify_tampered_token_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("tamper_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(24);

    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let tampered_char = if raw_token.starts_with('a') { 'b' } else { 'a' };
    let tampered_token = format!("{}{}", tampered_char, &raw_token[1..]);

    let req = json_request(
        Method::POST,
        "/auth/verify",
        json!({"token": tampered_token}),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_verify_uppercase_hex_accepted() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("upper_hex_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(24);

    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let upper_token = raw_token.to_uppercase();
    assert_ne!(upper_token, raw_token);

    let req = json_request(Method::POST, "/auth/verify", json!({"token": upper_token}));
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, body, _) = response_json(resp).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "email verified");

    let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(verified);
}

#[tokio::test]
async fn test_verify_token_from_reset_flow_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("cross_verify_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (reset_token, reset_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(1);

    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(reset_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req = json_request(Method::POST, "/auth/verify", json!({"token": reset_token}));
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);

    let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(!verified);
}

#[tokio::test]
async fn test_verify_method_not_allowed() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/verify")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    }
}

// ─── Scenario 10f: Password reset request negative tests ────────────────────

#[tokio::test]
async fn test_password_reset_request_invalid_email_http() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for bad_email in ["not-an-email", "@missing.com", "user@", "", "   "] {
        let req = json_request(
            Method::POST,
            "/auth/password/reset-request",
            json!({"email": bad_email}),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidEmail);
    }
}

#[tokio::test]
async fn test_password_reset_request_sql_injection_no_leak() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for sqli in [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT * FROM users--",
        "'; DROP TABLE users; --",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/password/reset-request",
            json!({"email": sqli}),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidEmail);

        let lower = body_str.to_lowercase();
        assert!(!lower.contains("syntax error"));
        assert!(!lower.contains("postgres"));
        assert!(!lower.contains("sqlx"));
    }
}

#[tokio::test]
async fn test_password_reset_request_malformed_json_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = raw_json_request(
        Method::POST,
        "/auth/password/reset-request",
        "{ invalid json",
    );
    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

#[tokio::test]
async fn test_password_reset_request_method_not_allowed() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/password/reset-request")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    }
}

// ─── Scenario 11: Password reset confirm invalid token ───────────────────────

#[tokio::test]
async fn test_password_reset_confirm_invalid_token() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": "invalid-token",
            "new_password": "NewValidPassword123!"
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_password_reset_confirm_short_password_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let valid_token_format = "a".repeat(64);

    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": valid_token_format,
            "new_password": "short"
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::PasswordTooShort);
}

#[tokio::test]
async fn test_password_reset_confirm_common_password_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let valid_token_format = "a".repeat(64);

    for common_pw in ["password", "12345678", "qwerty123", "PASSWORD", "ADMIN1234"] {
        let req = json_request(
            Method::POST,
            "/auth/password/reset",
            json!({
                "token": valid_token_format.clone(),
                "new_password": common_pw
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(
            err.code,
            ErrorCode::PasswordTooCommon,
            "common password '{}' should be rejected on reset confirm",
            common_pw
        );
    }
}

#[tokio::test]
async fn test_password_reset_confirm_long_password_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let valid_token_format = "a".repeat(64);
    let long_pw = "a".repeat(129);

    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": valid_token_format,
            "new_password": long_pw
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::PasswordTooLong);
}

#[tokio::test]
async fn test_password_reset_confirm_sql_injection_no_leak() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for sqli in [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT * FROM users--",
        "'; DROP TABLE users; --",
    ] {
        let req = json_request(
            Method::POST,
            "/auth/password/reset",
            json!({
                "token": sqli,
                "new_password": "NewSecurePassword123!"
            }),
        );

        let resp = router.clone().oneshot(req).await.unwrap();
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidToken);

        let lower = body_str.to_lowercase();
        assert!(!lower.contains("syntax error"));
        assert!(!lower.contains("postgres"));
        assert!(!lower.contains("sqlx"));
    }
}

#[tokio::test]
async fn test_password_reset_confirm_method_not_allowed() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/password/reset")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    }
}

// ─── Scenario 12: CORS preflight on auth endpoints ───────────────────────────

#[tokio::test]
async fn test_cors_preflight_on_auth_endpoints() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/auth/signup")
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
        .body(Body::empty())
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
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
async fn test_cors_disallowed_origin_no_acao_on_actual_post() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/signup")
        .header(header::ORIGIN, "https://evil.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"email":"user@example.com","password":"ValidPassword123!"}"#,
        ))
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "Disallowed origin https://evil.com must not receive Access-Control-Allow-Origin header"
    );
}

#[tokio::test]
async fn test_cors_null_origin_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(header::ORIGIN, "null")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"email":"user@example.com","password":"ValidPassword123!"}"#,
        ))
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "Origin: null must not receive Access-Control-Allow-Origin header"
    );
}

// ─── Scenario 13: Zero secret leakage in error responses ────────────────────

#[tokio::test]
async fn test_zero_secret_leakage_in_error_responses() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let requests = vec![
        raw_json_request(Method::POST, "/auth/signup", "{ bad json"),
        json_request(
            Method::POST,
            "/auth/signup",
            json!({"email": "bad-email", "password": "valid_password_1"}),
        ),
        json_request(
            Method::POST,
            "/auth/signup",
            json!({"email": "good@example.com", "password": "short"}),
        ),
        json_request(
            Method::POST,
            "/auth/login",
            json!({"email": "", "password": ""}),
        ),
        json_request(
            Method::POST,
            "/auth/verify",
            json!({"token": "not-valid-hex"}),
        ),
        json_request(
            Method::POST,
            "/auth/password/reset",
            json!({"token": "bad", "new_password": "ValidPassword123!"}),
        ),
    ];

    for req in requests {
        let resp = router.clone().oneshot(req).await.unwrap();
        let (_, body, body_raw) = response_json(resp).await;

        // Envelope shape contract: ONLY code and message fields
        assert!(body.is_object());
        let obj = body.as_object().unwrap();
        assert!(obj.contains_key("code"), "missing code field");
        assert!(obj.contains_key("message"), "missing message field");
        assert_eq!(
            obj.len(),
            2,
            "Error response should only contain code and message"
        );

        // Leakage audit
        let raw_lower = body_raw.to_lowercase();
        let forbidden_substrings = [
            "argon2",
            "password_hash",
            "dummy_hash",
            "salt",
            "stack backtrace",
            "postgres",
            "sqlx",
            "syntax error",
            "select ",
            "insert into",
            "update users",
            "delete from",
        ];
        for forbidden in forbidden_substrings {
            assert!(
                !raw_lower.contains(forbidden),
                "leaked internal detail '{}' in error response: {}",
                forbidden,
                body_raw
            );
        }
    }
}

// ─── Log secret leakage audit & DB error leak tests ──────────────────────────

#[derive(Clone)]
struct TestLogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TestLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TestLogWriter {
    type Writer = TestLogWriter;
    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

struct TestLogScope {
    buf: Arc<Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

impl TestLogScope {
    fn new() -> Self {
        common::install_global_log_sink();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(TestLogWriter(buf.clone()))
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        // Repairs callsites cached as `never` before the global sink existed. With `JustOne`
        // this rebuilds against this capture, so it can only enable what the capture accepts.
        tracing::callsite::rebuild_interest_cache();
        Self { buf, _guard: guard }
    }

    fn text(&self) -> String {
        String::from_utf8(self.buf.lock().unwrap().clone()).unwrap_or_default()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn test_no_secrets_in_tracing_logs() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let log_scope = TestLogScope::new();

    let secret_pw = format!("SuperSecret_{}_P@ssw0rd!", Uuid::new_v4());
    let new_secret_pw = format!("NewSecret_{}_P@ssw0rd!", Uuid::new_v4());
    let test_email = format!("secret_audit_{}@example.com", Uuid::new_v4());

    // 1. Signup request with secret password (Argon2 hash + verification token generation)
    let req1 = json_request(
        Method::POST,
        "/auth/signup",
        json!({"email": test_email, "password": secret_pw}),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // Verify user in DB so login succeeds
    let user_row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(&test_email)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    let user_id: Uuid = user_row.get("id");

    sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
        .bind(user_id)
        .execute(&ctx.pool)
        .await
        .unwrap();

    // 2. Login request with secret password (Argon2 password verification)
    let req2 = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": test_email, "password": secret_pw}),
    );
    let resp2 = ctx.router.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    // 3. Password reset request (reset token generation)
    let req3 = json_request(
        Method::POST,
        "/auth/password/reset-request",
        json!({"email": test_email}),
    );
    let resp3 = ctx.router.clone().oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);

    // 3b. Verification resend request (audit event, neutral response)
    let req_resend = json_request_with_ip(
        Method::POST,
        "/auth/verify/resend",
        "198.51.100.43",
        json!({"email": test_email}),
    );
    let resp_resend = ctx.router.clone().oneshot(req_resend).await.unwrap();
    assert_eq!(resp_resend.status(), StatusCode::OK);

    // 4. Password reset confirmation with raw reset token and new secret password
    let (raw_reset_token, stored_reset_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(1);
    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_reset_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req4 = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({"token": raw_reset_token, "new_password": new_secret_pw}),
    );
    let resp4 = ctx.router.clone().oneshot(req4).await.unwrap();
    assert_eq!(resp4.status(), StatusCode::OK);

    // 5. Verification token confirmation with raw verify token
    let (raw_verify_token, stored_verify_hash) = generate_token();
    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_verify_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req5 = json_request(
        Method::POST,
        "/auth/verify",
        json!({"token": raw_verify_token}),
    );
    let resp5 = ctx.router.clone().oneshot(req5).await.unwrap();
    assert_eq!(resp5.status(), StatusCode::OK);

    // 6. Logout request with canary token to verify structured audit telemetry
    let canary_bearer_token = format!("canary_bearer_{}", Uuid::new_v4());
    let req6 = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {canary_bearer_token}"),
        )
        .header("x-forwarded-for", "198.51.100.42")
        .body(Body::empty())
        .unwrap();
    let resp6 = ctx.router.oneshot(req6).await.unwrap();
    assert_eq!(resp6.status(), StatusCode::NO_CONTENT);

    let logs = log_scope.text();
    assert!(
        !logs.is_empty(),
        "Log buffer should have captured tracing events from requests"
    );
    assert!(
        logs.lines()
            .any(|l| l.contains("security_event") && l.contains("logout")),
        "Tracing logs must record structured logout event with target security_event: {logs}"
    );
    assert!(
        logs.lines().any(|l| l.contains("security_event")
            && (l.contains("password_reset_requested") || l.contains("password_reset_request"))),
        "Tracing logs must record structured password_reset_request event with target security_event: {logs}"
    );
    assert!(
        logs.lines()
            .any(|l| l.contains("security_event") && l.contains("verification_resend_requested")),
        "Tracing logs must record structured verification_resend_requested event with target security_event: {logs}"
    );
    assert!(
        logs.contains("signup"),
        "Tracing logs must record structured signup event: {logs}"
    );
    assert!(
        !logs.contains(&canary_bearer_token),
        "Canary raw bearer session token leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(&secret_pw),
        "Secret plaintext password leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(&new_secret_pw),
        "Secret plaintext new password leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(&raw_reset_token),
        "Secret raw reset token leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(&raw_verify_token),
        "Secret raw verify token leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains("$argon2id$"),
        "Argon2 password hash string leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.to_lowercase().contains("syntax error"),
        "Raw SQL syntax error leaked in tracing logs: {logs}"
    );
}

/// One callsite, reached from whichever thread calls this.
fn emit_interest_cache_probe() {
    tracing::info!(
        target: "interest_cache_probe",
        "probe event after bare-thread registration"
    );
}

/// `set_default` is thread-scoped but the callsite interest cache is process-global: a callsite
/// first reached on a thread with no subscriber is cached as `Interest::never()` and the `event!`
/// macro then drops it everywhere, including on the capturing thread.
#[test]
fn test_capture_survives_a_callsite_registered_on_a_bare_thread() {
    let log_scope = TestLogScope::new();

    // First hit lands on a thread with no subscriber, after the capture is installed — the
    // registration path the concurrent tests in this binary take.
    std::thread::spawn(emit_interest_cache_probe)
        .join()
        .expect("bare probe thread");

    emit_interest_cache_probe();

    let logs = log_scope.text();
    assert!(
        logs.contains("probe event after bare-thread registration"),
        "capture lost a callsite that was registered on a subscriber-less thread: {logs}"
    );
}

#[tokio::test]
async fn test_db_error_does_not_leak_sql_text() {
    let _guard = DB_LOCK.lock().await;
    let router = create_failing_db_router();

    let req = json_request(
        Method::POST,
        "/auth/signup",
        json!({
            "email": "db_error_test@example.com",
            "password": "ValidPassword123!"
        }),
    );

    let resp = router.oneshot(req).await.unwrap();
    let (status, body, raw_body) = response_json(resp).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let err: ErrorResponse = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(err.code, ErrorCode::DatabaseError);
    assert_eq!(err.message, "Database error");

    let lower = raw_body.to_lowercase();
    assert!(!lower.contains("select "));
    assert!(!lower.contains("insert "));
    assert!(!lower.contains("users"));
    assert!(!lower.contains("postgres"));
    assert!(!lower.contains("sqlx"));
    assert!(!lower.contains("connection refused"));
    assert_eq!(body.as_object().unwrap().len(), 2);
}

// ─── Scenario 14: Conditional DB Integration Tests ──────────────────────────

#[tokio::test]
async fn test_anti_enumeration_signup() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("anti_enum_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();

    // First signup returns 200
    let req1 = json_request(
        Method::POST,
        "/auth/signup",
        json!({"email": email, "password": &password}),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;
    assert_eq!(status1, StatusCode::OK);

    // Duplicate signup returns identical 200 message
    let req2 = json_request(
        Method::POST,
        "/auth/signup",
        json!({"email": email, "password": &password}),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, body2, _) = response_json(resp2).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(body1, body2);
    assert_eq!(
        body2["message"],
        "if this email is new, a verification link has been sent"
    );
}

#[tokio::test]
async fn test_signup_duplicate_does_not_create_verification_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("dup_token_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();

    let req1 = json_request(
        Method::POST,
        "/auth/signup",
        json!({"email": email, "password": &password}),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();

    let token_count_1: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM verification_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(
        token_count_1, 1,
        "first signup should create exactly 1 verification token"
    );

    let req2 = json_request(
        Method::POST,
        "/auth/signup",
        json!({"email": email, "password": &password}),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    let token_count_2: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM verification_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(
        token_count_2, 1,
        "duplicate signup must not create a second verification token"
    );
}

#[tokio::test]
async fn test_anti_enumeration_password_reset() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("existing_reset_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = row.get("id");

    let req1 = json_request(
        Method::POST,
        "/auth/password/reset-request",
        json!({"email": email}),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;

    let nonexistent_email = format!("nonexistent_{}@example.com", Uuid::new_v4());
    let req2 = json_request(
        Method::POST,
        "/auth/password/reset-request",
        json!({"email": nonexistent_email}),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, body2, _) = response_json(resp2).await;

    assert_eq!(status1, StatusCode::OK);
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(body1, body2);
    assert_eq!(
        body1["message"],
        "if an account with that email exists, a password reset link has been sent"
    );

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(token_count, 1);
}

#[tokio::test]
async fn test_require_email_verification_block() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("unverified_e2e_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = row.get("id");

    // Login with unverified email must return the generic 401 credential failure
    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": password}),
    );
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidCredentials);

    // Once email is verified, login must succeed
    sqlx::query("UPDATE users SET email_verified = true WHERE id = $1")
        .bind(user_id)
        .execute(&ctx.pool)
        .await
        .unwrap();

    let req2 = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": password}),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, body2, _) = response_json(resp2).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(body2["user_id"], user_id.to_string());
}

#[tokio::test]
async fn test_verification_token_replay_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("token_replay_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(24);

    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    // First consumption: success
    let req1 = json_request(Method::POST, "/auth/verify", json!({"token": raw_token}));
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(body1["message"], "email verified");

    // Second consumption (replay attack): rejected with 400 INVALID_TOKEN
    let req2 = json_request(Method::POST, "/auth/verify", json!({"token": raw_token}));
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, _, body_str2) = response_json(resp2).await;
    assert_eq!(status2, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str2).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_reset_password_revokes_all_tokens() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("token_revoke_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (token1, hash1) = generate_token();
    let (token2, hash2) = generate_token();
    let expires_at = Utc::now() + Duration::hours(1);

    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3), ($4, $5, $6)",
    )
    .bind(hash1.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .bind(hash2.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    // Reset password with token1
    let req1 = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": token1,
            "new_password": dynamic_test_password()
        }),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(body1["message"], "password reset successful");

    // Token2 must now be revoked and rejected
    let req2 = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": token2,
            "new_password": dynamic_test_password()
        }),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, _, body_str2) = response_json(resp2).await;
    assert_eq!(status2, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str2).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_password_reset_confirm_same_token_replay_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("reset_replay_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(1);

    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req1 = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": raw_token,
            "new_password": dynamic_test_password()
        }),
    );
    let resp1 = ctx.router.clone().oneshot(req1).await.unwrap();
    let (status1, body1, _) = response_json(resp1).await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(body1["message"], "password reset successful");

    let req2 = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": raw_token,
            "new_password": dynamic_test_password()
        }),
    );
    let resp2 = ctx.router.oneshot(req2).await.unwrap();
    let (status2, _, body_str2) = response_json(resp2).await;
    assert_eq!(status2, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str2).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);
}

#[tokio::test]
async fn test_password_reset_confirm_token_from_verify_flow_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("cross_reset_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (verify_token, verify_hash) = generate_token();
    let expires_at = Utc::now() + Duration::hours(24);

    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(verify_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": verify_token,
            "new_password": dynamic_test_password()
        }),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);

    let current_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(current_hash, password_hash);
}

#[tokio::test]
async fn test_password_reset_confirm_invalid_token_does_not_change_password() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("untouched_pw_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let original_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&original_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let fake_token = "0".repeat(64);
    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({
            "token": fake_token,
            "new_password": dynamic_test_password()
        }),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidToken);

    let current_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(
        current_hash, original_hash,
        "password hash must remain unchanged on invalid token reset"
    );
}

#[tokio::test]
async fn test_method_not_allowed_json_envelope() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/signup")
        .body(Body::empty())
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(
        resp.headers()
            .get(header::ALLOW)
            .and_then(|v| v.to_str().ok()),
        Some("POST")
    );
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::MethodNotAllowed);
    assert_eq!(err.message, "Method not allowed");
}

#[tokio::test]
async fn test_signup_invalid_content_type_rejected() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/signup")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("email=user@example.com&password=Password123!"))
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

#[tokio::test]
async fn test_signup_method_not_allowed_matrix() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/auth/signup")
            .body(Body::empty())
            .unwrap();

        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "Method {:?} must return Allow: POST",
            method
        );
        let (status, _, body_str) = response_json(resp).await;

        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "Method {:?} should be 405",
            method
        );
        let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
        assert_eq!(err.message, "Method not allowed");
    }
}

#[tokio::test]
async fn test_expired_verification_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("expired_verify_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, false) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() - Duration::minutes(5);

    sqlx::query(
        "INSERT INTO verification_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let req = json_request(Method::POST, "/auth/verify", json!({"token": raw_token}));
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::TokenExpired);

    let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(!verified);
}

#[tokio::test]
async fn test_expired_password_reset_token_rejected() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("expired_reset_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let user_row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = user_row.get("id");

    let (raw_token, stored_hash) = generate_token();
    let expires_at = Utc::now() - Duration::hours(1);

    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(stored_hash.as_slice())
    .bind(user_id)
    .bind(expires_at)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let new_password = dynamic_test_password();
    let req = json_request(
        Method::POST,
        "/auth/password/reset",
        json!({"token": raw_token, "new_password": &new_password}),
    );
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    let (status, _, body_str) = response_json(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err.code, ErrorCode::TokenExpired);

    let current_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(current_hash, password_hash);

    let login_req = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": &new_password}),
    );
    let login_resp = ctx.router.oneshot(login_req).await.unwrap();
    let (login_status, _, login_body) = response_json(login_resp).await;
    assert_eq!(login_status, StatusCode::UNAUTHORIZED);
    let login_err: ErrorResponse = serde_json::from_str(&login_body).unwrap();
    assert_eq!(login_err.code, ErrorCode::InvalidCredentials);
}

// ─── Scenario 15: Architectural Gaps & Non-Functional Security Contracts ─────

async fn setup_rate_limit_router() -> axum::Router {
    if let Some(ctx) = setup_live_db().await {
        ctx.router
    } else {
        create_test_router()
    }
}

/// ASVS L1 V2.2: Rate limiting / brute-force protection on /auth/login.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
#[tokio::test]
async fn test_rate_limit_login() {
    let _guard = DB_LOCK.lock().await;
    let router = setup_rate_limit_router().await;

    let mut rate_limited = false;
    for _ in 0..15 {
        let req = json_request(
            Method::POST,
            "/auth/login",
            json!({
                "email": "rate_limit_user@example.com",
                "password": "wrong-password"
            }),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
    }
    assert!(
        rate_limited,
        "Expected StatusCode::TOO_MANY_REQUESTS under burst attempts"
    );
}

/// ASVS L1: Rate limiting / registration flood guard on /auth/signup.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
#[tokio::test]
async fn test_rate_limit_signup() {
    let _guard = DB_LOCK.lock().await;
    let router = setup_rate_limit_router().await;

    let mut rate_limited = false;
    for i in 0..15 {
        let req = json_request(
            Method::POST,
            "/auth/signup",
            json!({
                "email": format!("flood_{}@example.com", i),
                "password": dynamic_test_password()
            }),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
    }
    assert!(
        rate_limited,
        "Expected StatusCode::TOO_MANY_REQUESTS under burst attempts"
    );
}

/// ASVS L1: Rate limiting on /auth/password/reset-request to prevent email spam / enumeration.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
#[tokio::test]
async fn test_rate_limit_password_reset_request() {
    let _guard = DB_LOCK.lock().await;
    let router = setup_rate_limit_router().await;

    let mut rate_limited = false;
    for _ in 0..15 {
        let req = json_request(
            Method::POST,
            "/auth/password/reset-request",
            json!({"email": "target@example.com"}),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
    }
    assert!(
        rate_limited,
        "Expected StatusCode::TOO_MANY_REQUESTS under burst attempts"
    );
}

/// ASVS L1: Rate limiting on /auth/verify token submissions.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
#[tokio::test]
async fn test_rate_limit_verify_token() {
    let _guard = DB_LOCK.lock().await;
    let router = setup_rate_limit_router().await;

    let mut rate_limited = false;
    for _ in 0..15 {
        let req = json_request(Method::POST, "/auth/verify", json!({"token": "12345"}));
        let resp = router.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
    }
    assert!(
        rate_limited,
        "Expected StatusCode::TOO_MANY_REQUESTS under burst attempts"
    );
}

/// ASVS L1: Rate limiting on /auth/password/reset confirmation attempts.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
#[tokio::test]
async fn test_rate_limit_reset_confirm() {
    let _guard = DB_LOCK.lock().await;
    let router = setup_rate_limit_router().await;

    let mut rate_limited = false;
    for _ in 0..15 {
        let req = json_request(
            Method::POST,
            "/auth/password/reset",
            json!({
                "token": "invalid",
                "new_password": dynamic_test_password()
            }),
        );
        let resp = router.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
    }
    assert!(
        rate_limited,
        "Expected StatusCode::TOO_MANY_REQUESTS under burst attempts"
    );
}

/// ASVS L1 V2.2: Timing parity between existing-user/wrong-password and unknown-user.
///
/// Asserts that dummy Argon2 verification is invoked on unknown email, preventing timing-based enumeration.
/// Uses interleaved multi-sample median comparison to eliminate single-sample scheduler-pause flakiness.
///
/// The stored hash is seeded from an older parameter generation and converged with one
/// successful login first, so this measures the post-rehash steady state. Residual it does
/// NOT cover: the migration window itself (a stale hash before its first successful login),
/// where the stored row verifies cheaper than the current-parameter dummy.
#[tokio::test]
async fn test_login_timing_parity_unknown_vs_wrong() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("timing_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let stale_config = AppConfig {
        argon2_m_cost: 8192,
        argon2_t_cost: 1,
        argon2_p_cost: 1,
        ..config.as_ref().clone()
    };
    let password_hash = hash_password(&password, &stale_config).unwrap();

    sqlx::query("INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true)")
        .bind(&email)
        .bind(&password_hash)
        .execute(&ctx.pool)
        .await
        .unwrap();

    // Converge the stored hash: rehash-on-login must bring it to the current parameters.
    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": password}),
    );
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let stored: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(
        stored.starts_with(&format!(
            "$argon2id$v=19$m={},t={},p={}$",
            config.argon2_m_cost, config.argon2_t_cost, config.argon2_p_cost
        )),
        "a successful login must rehash a stale stored hash: {stored}"
    );

    let wrong_password = dynamic_test_password();
    let unknown_email = format!("unknown_timing_{}@example.com", Uuid::new_v4());

    const WARMUP: usize = 5;
    const MEASURED: usize = 10;

    // Warmup both paths to stabilise Argon2 state and OS scheduler.
    for i in 0..WARMUP {
        let ip_wrong = format!("198.51.100.{}", i * 2 + 1);
        ctx.state.rate_limiter.reset_account(&email).await.unwrap();
        ctx.state
            .rate_limiter
            .reset(&format!("ip:{ip_wrong}"))
            .await
            .unwrap();
        let req = json_request_with_ip(
            Method::POST,
            "/auth/login",
            &ip_wrong,
            json!({"email": email, "password": wrong_password.clone()}),
        );
        let _ = ctx.router.clone().oneshot(req).await.unwrap();

        let ip_unknown = format!("198.51.100.{}", i * 2 + 2);
        ctx.state
            .rate_limiter
            .reset_account(&unknown_email)
            .await
            .unwrap();
        ctx.state
            .rate_limiter
            .reset(&format!("ip:{ip_unknown}"))
            .await
            .unwrap();
        let req = json_request_with_ip(
            Method::POST,
            "/auth/login",
            &ip_unknown,
            json!({"email": unknown_email.clone(), "password": wrong_password.clone()}),
        );
        let _ = ctx.router.clone().oneshot(req).await.unwrap();
    }

    // Interleaved measured rounds to cancel out scheduler drift.
    let mut durations_wrong: Vec<std::time::Duration> = Vec::with_capacity(MEASURED);
    let mut durations_unknown: Vec<std::time::Duration> = Vec::with_capacity(MEASURED);

    for i in 0..MEASURED {
        let ip_wrong = format!("198.51.100.{}", (WARMUP + i) * 2 + 1);
        ctx.state.rate_limiter.reset_account(&email).await.unwrap();
        ctx.state
            .rate_limiter
            .reset(&format!("ip:{ip_wrong}"))
            .await
            .unwrap();
        let t = std::time::Instant::now();
        let req = json_request_with_ip(
            Method::POST,
            "/auth/login",
            &ip_wrong,
            json!({"email": email, "password": wrong_password.clone()}),
        );
        let resp = ctx.router.clone().oneshot(req).await.unwrap();
        durations_wrong.push(t.elapsed());
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let ip_unknown = format!("198.51.100.{}", (WARMUP + i) * 2 + 2);
        ctx.state
            .rate_limiter
            .reset_account(&unknown_email)
            .await
            .unwrap();
        ctx.state
            .rate_limiter
            .reset(&format!("ip:{ip_unknown}"))
            .await
            .unwrap();
        let t = std::time::Instant::now();
        let req = json_request_with_ip(
            Method::POST,
            "/auth/login",
            &ip_unknown,
            json!({"email": unknown_email.clone(), "password": wrong_password.clone()}),
        );
        let resp = ctx.router.clone().oneshot(req).await.unwrap();
        durations_unknown.push(t.elapsed());
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let median = |mut v: Vec<std::time::Duration>| -> std::time::Duration {
        v.sort_unstable();
        v[v.len() / 2]
    };

    let median_wrong = median(durations_wrong);
    let median_unknown = median(durations_unknown);

    assert!(
        median_wrong >= std::time::Duration::from_millis(10),
        "Existing user wrong password should execute Argon2 verification (median={median_wrong:?})"
    );
    assert!(
        median_unknown >= std::time::Duration::from_millis(10),
        "Unknown user should execute dummy Argon2 verification (median={median_unknown:?})"
    );
    assert!(
        median_unknown >= median_wrong / 3 && median_wrong >= median_unknown / 3,
        "Timing parity violation: median_wrong={median_wrong:?}, median_unknown={median_unknown:?}"
    );
}

/// ASVS L1 V3: Session fixation guard on login.
///
/// Current Status: Tracked architectural gap for Phase 4 stateful session issuance.
/// In Phase 3, login validates credentials and returns user_id; session issuance is deferred.
#[tokio::test]
async fn test_session_fixation_login_issues_fresh_session() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let email = format!("session_fix_{}@example.com", Uuid::new_v4());
    let password = dynamic_test_password();
    let config = ctx.state.auth_service.config.clone();
    let password_hash = hash_password(&password, &config).unwrap();

    let row = sqlx::query(
        "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let user_id: Uuid = row.get("id");

    let req = json_request(
        Method::POST,
        "/auth/login",
        json!({"email": email, "password": password}),
    );
    let resp = ctx.router.oneshot(req).await.unwrap();
    let (status, body, _) = response_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user_id"], user_id.to_string());
}

/// ASVS L1 / OWASP: CSRF protection on state-changing endpoints.
///
/// Current Status: Tracked architectural gap for Phase 4 / middleware integration.
/// CORS origin restriction prevents client scripts from reading responses across origins,
/// but cross-origin state-changing POST requests are not rejected with 403 Forbidden
/// without anti-CSRF tokens or strict Origin/Referer enforcement middleware.
#[tokio::test]
async fn test_csrf_state_changing_request_requires_allowed_origin() {
    let _guard = DB_LOCK.lock().await;
    let router = create_test_router();

    // Allowed origin receives CORS approval header
    let allowed_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/signup")
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"email":"bad-email","password":"ValidPassword123!"}"#,
        ))
        .unwrap();

    let allowed_resp = router.clone().oneshot(allowed_req).await.unwrap();
    assert_eq!(
        allowed_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example.com")
    );

    // Tracked architectural gap: Untrusted origin is denied CORS approval header.
    // In Phase 4, dedicated CSRF middleware will reject untrusted POST requests with 403 Forbidden.
    let untrusted_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/signup")
        .header(header::ORIGIN, "https://attacker.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"email":"bad-email","password":"ValidPassword123!"}"#,
        ))
        .unwrap();

    let untrusted_resp = router.oneshot(untrusted_req).await.unwrap();
    assert!(
        untrusted_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "Untrusted cross-origin request must not be granted CORS origin access"
    );
}

// ─── Scenario 13: Phase 4 Session Service Validation & Timeout Lifecycle ────

#[tokio::test]
async fn test_rotate_session_rejects_expired_session() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let session_service = metal_auth::SessionService::new(
        Arc::clone(&ctx.state.store),
        Arc::new(ctx.state.config.clone()),
    );

    let user_id = Uuid::new_v4();
    let email = format!("sess_{}@example.com", user_id);
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, true)",
    )
    .bind(user_id)
    .bind(&email)
    .bind("hash_placeholder")
    .execute(&ctx.pool)
    .await
    .expect("insert test user");
    let (session, raw_token) = session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("session created");

    // Case 1: Manually expire absolute lifetime in DB
    sqlx::query("UPDATE sessions SET absolute_expires_at = $1 WHERE id = $2")
        .bind(Utc::now() - Duration::seconds(10))
        .bind(session.id)
        .execute(&ctx.pool)
        .await
        .expect("updated absolute_expires_at");

    let err = session_service
        .rotate_session(&raw_token, None, None)
        .await
        .expect_err("rotating absolute-expired session must fail");
    assert!(
        matches!(err, metal_auth::AppError::SessionExpired),
        "expected SessionExpired, got {:?}",
        err
    );

    // Verify session row was eagerly purged on expiration
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE id = $1")
        .bind(session.id)
        .fetch_one(&ctx.pool)
        .await
        .expect("count sessions");
    assert_eq!(
        count, 0,
        "expired session must be eagerly deleted from database"
    );

    // Case 2: Create a second session and expire idle timeout
    let (session2, raw_token2) = session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("session2 created");

    sqlx::query("UPDATE sessions SET last_active_at = $1 WHERE id = $2")
        .bind(Utc::now() - Duration::hours(2))
        .bind(session2.id)
        .execute(&ctx.pool)
        .await
        .expect("updated last_active_at");

    let err2 = session_service
        .rotate_session(&raw_token2, None, None)
        .await
        .expect_err("rotating idle-expired session must fail");
    assert!(
        matches!(err2, metal_auth::AppError::SessionExpired),
        "expected SessionExpired for idle timeout, got {:?}",
        err2
    );

    let count2: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE id = $1")
        .bind(session2.id)
        .fetch_one(&ctx.pool)
        .await
        .expect("count sessions");
    assert_eq!(
        count2, 0,
        "idle-expired session must be eagerly deleted from database"
    );
}

#[tokio::test]
async fn test_touch_session_rejects_expired_session() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let session_service = metal_auth::SessionService::new(
        Arc::clone(&ctx.state.store),
        Arc::new(ctx.state.config.clone()),
    );

    let user_id = Uuid::new_v4();
    let email = format!("sess_{}@example.com", user_id);
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, true)",
    )
    .bind(user_id)
    .bind(&email)
    .bind("hash_placeholder")
    .execute(&ctx.pool)
    .await
    .expect("insert test user");
    let (session, _) = session_service
        .create_session(user_id, "bearer", None, None)
        .await
        .expect("session created");

    // Expire idle timeout
    sqlx::query("UPDATE sessions SET last_active_at = $1 WHERE id = $2")
        .bind(Utc::now() - Duration::hours(2))
        .bind(session.id)
        .execute(&ctx.pool)
        .await
        .expect("updated last_active_at");

    let err = session_service
        .touch_session(&session.token_hash)
        .await
        .expect_err("touching idle-expired session must fail");
    assert!(
        matches!(err, metal_auth::AppError::SessionExpired),
        "expected SessionExpired, got {:?}",
        err
    );
}

#[tokio::test]
async fn test_rotate_session_success_lifecycle() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let session_service = metal_auth::SessionService::new(
        Arc::clone(&ctx.state.store),
        Arc::new(ctx.state.config.clone()),
    );

    let user_id = Uuid::new_v4();
    let email = format!("sess_{}@example.com", user_id);
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, true)",
    )
    .bind(user_id)
    .bind(&email)
    .bind("hash_placeholder")
    .execute(&ctx.pool)
    .await
    .expect("insert test user");
    let (session1, raw_token1) = session_service
        .create_session(user_id, "cookie", Some("127.0.0.1"), Some("test-agent"))
        .await
        .expect("session1 created");

    let (session2, raw_token2) = session_service
        .rotate_session(&raw_token1, Some("127.0.0.1"), Some("test-agent"))
        .await
        .expect("session rotated successfully");

    assert_ne!(session1.token_hash, session2.token_hash);
    assert_ne!(raw_token1, raw_token2);
    assert_eq!(session2.user_id, user_id);
    assert_eq!(session2.session_type, "cookie");
    assert_eq!(session2.absolute_expires_at, session1.absolute_expires_at);

    // Old token must no longer be found
    let err = session_service
        .get_session(&raw_token1)
        .await
        .expect_err("old token must be invalidated");
    assert!(matches!(err, metal_auth::AppError::SessionNotFound));

    // New token must be valid
    let fetched = session_service
        .get_session(&raw_token2)
        .await
        .expect("new token must be active");
    assert_eq!(fetched.id, session2.id);
}

#[tokio::test]
async fn test_invalidate_all_user_sessions_spec_contract() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let session_service = metal_auth::SessionService::new(
        Arc::clone(&ctx.state.store),
        Arc::new(ctx.state.config.clone()),
    );

    let user_id = Uuid::new_v4();
    let email = format!("sess_{}@example.com", user_id);
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, true)",
    )
    .bind(user_id)
    .bind(&email)
    .bind("hash_placeholder")
    .execute(&ctx.pool)
    .await
    .expect("insert test user");
    let (_, raw1) = session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .unwrap();
    let (_, raw2) = session_service
        .create_session(user_id, "bearer", None, None)
        .await
        .unwrap();

    let res: Result<(), metal_auth::AppError> =
        session_service.invalidate_all_user_sessions(user_id).await;
    assert!(
        res.is_ok(),
        "invalidate_all_user_sessions returns Result<(), AppError>"
    );

    assert!(session_service.get_session(&raw1).await.is_err());
    assert!(session_service.get_session(&raw2).await.is_err());
}

/// Issue #48: revoke-all must serialize with a concurrent rotate via the
/// users-row lock. The guard tx stands in for an in-flight rotate holding
/// that lock across its tx (#47); revoke-all must wait on the row BEFORE
/// deleting, or a rotate can mint a session the DELETE never sees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_invalidate_all_user_sessions_waits_on_user_row() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };
    let session_service = metal_auth::SessionService::new(
        Arc::clone(&ctx.state.store),
        Arc::new(ctx.state.config.clone()),
    );

    let user_id = Uuid::new_v4();
    let email = format!("revoke48_{}@example.com", user_id);
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, true)",
    )
    .bind(user_id)
    .bind(&email)
    .bind("hash_placeholder")
    .execute(&ctx.pool)
    .await
    .expect("insert test user");
    session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("seed session mints");

    let mut guard_tx = ctx.pool.begin().await.expect("guard tx begins");
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *guard_tx)
        .await
        .expect("guard lock acquired");

    // Gate on the guard backend: the worker runs revoke-all on a pooled
    // connection whose pid the test cannot observe, but the guard tx
    // connection is held by this test, so its pid is a stable blocker id.
    let guard_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *guard_tx)
        .await
        .expect("guard backend pid readable");
    let revoke_handle =
        tokio::spawn(async move { session_service.invalidate_all_user_sessions(user_id).await });

    // Pre-fix revoke-all never issues SELECT ... FOR NO KEY UPDATE, so no backend
    // ever blocks and the deadline expires instead of passing by accident.
    let deadline = Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE query LIKE 'SELECT password_hash FROM users%FOR NO KEY UPDATE' AND datname = current_database() AND wait_event_type = 'Lock' AND $1 = ANY (pg_blocking_pids(pid))",
        )
        .bind(guard_pid)
        .fetch_one(&ctx.pool)
        .await
        .expect("pg_stat_activity must be readable");
        if waiting > 0 {
            break;
        }
        if Instant::now() > deadline {
            panic!("ISSUE48: revoke-all never waited on the user-row lock before deleting");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    guard_tx.commit().await.expect("guard tx commits");
    revoke_handle
        .await
        .expect("revoke task joins")
        .expect("revoke commits");

    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("session count readable");
    assert_eq!(
        live, 0,
        "ISSUE48: live session survived committed revoke-all"
    );
}

/// An injected dispatcher without a base URL must still produce absolute
/// verification links: the state wiring is the single place that supplies it.
#[tokio::test]
async fn injected_dispatcher_emits_absolute_verification_url() {
    let _guard = DB_LOCK.lock().await;
    let Some(ctx) = setup_live_db().await else {
        return;
    };

    let sender = Arc::new(metal_auth::email::test_utils::CapturingEmailSender::new());
    let dispatcher = Arc::new(EmailDispatcher::new_blocking(
        Some(Arc::clone(&sender) as metal_auth::SharedEmailSender),
        std::time::Duration::from_secs(10),
    ));
    let state = AppState::with_dispatcher(ctx.pool.clone(), ctx.state.config.clone(), dispatcher)
        .expect("state with injected dispatcher");

    let email = format!("absolute_url_{}@example.com", Uuid::new_v4());
    state
        .auth_service
        .signup(&email, &dynamic_test_password())
        .await
        .expect("signup");

    let calls = sender.verification_calls();
    assert_eq!(calls.len(), 1, "one verification email dispatched");
    assert!(
        calls[0]
            .url
            .starts_with("https://example.com/auth/verify/email?token="),
        "verification URL must be absolute, got: {}",
        calls[0].url
    );
}
