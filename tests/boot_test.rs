#![cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]

#[cfg(any(feature = "postgres", feature = "mysql"))]
use std::str::FromStr;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::Utc;
#[cfg(feature = "postgres")]
use metal_auth::{AppConfig, EmailDispatcher, ProviderConfig};
use metal_auth::{
    AppError, AppState, Auth, Config, ConfigError, PasswordResetToken, Session, User, UserResponse,
    VerificationToken,
};
#[cfg(any(feature = "postgres", feature = "mysql"))]
use metal_auth::{ErrorCode, ErrorResponse};
#[cfg(feature = "postgres")]
use sqlx::PgPool;
use tower::Service;
use uuid::Uuid;

fn test_config() -> Config {
    Config {
        database_url: "postgres://user:pass@localhost:5432/metal_auth_test".into(),
        backend: metal_auth::DatabaseBackend::Postgres,
        mongo: None,
        port: 8080,
        allowed_origins: vec!["https://app.example.com".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
        allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
        max_connections: 10,
        min_connections: 2,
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
        // These fixtures never touch a live database (lazy pools); the
        // DB-backed limiter would fail closed on the unreachable store.
        // Boot/routing assertions do not exercise limiting.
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
            // Boot/routing fixtures build state without an email sender.
            require_email_verification: false,
            ..metal_auth::AppConfig::default()
        },
        trust_proxy_hops: 0,
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_facade_rejects_keyless_totp_config() {
    let mut cfg = test_config();
    cfg.totp.encryption_key = None;

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    // The gate belongs to router construction, so the state itself is still valid.
    let state = AppState::new(pool, cfg).expect("keyless config is a valid AppState");

    let result = Auth::from_state(state);
    assert!(
        matches!(
            result,
            Err(AppError::Config(ConfigError::InvalidValue { field, .. }))
                if field == "totp.encryption_key"
        ),
        "a keyless TOTP config must not build the app"
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_insecure_cookie_rejected_on_https_base_url() {
    let mut cfg = test_config();
    assert!(cfg.base_url.starts_with("https://"));
    cfg.session.cookie_secure = false;

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let result = AppState::new(pool, cfg);
    assert!(
        matches!(
            result,
            Err(AppError::Config(ConfigError::InvalidValue { field, .. }))
                if field == "cookie_secure"
        ),
        "an https BASE_URL with insecure cookies must not boot"
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_keyed_config_serves_the_totp_verification_route() {
    let cfg = test_config();

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let state = AppState::new(pool, cfg).expect("keyed config is a valid AppState");
    let mut auth = Auth::from_state(state).expect("keyed config builds the app");

    let req = Request::builder()
        .uri("/auth/totp/verify")
        .method(Method::POST)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .unwrap();

    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let err_envelope: ErrorResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(err_envelope.code, ErrorCode::ValidationError);
}

#[cfg(any(feature = "mysql", feature = "mongodb"))]
fn non_postgres_router_config(backend: metal_auth::DatabaseBackend, database_url: &str) -> Config {
    let mut cfg = test_config();
    cfg.database_url = database_url.into();
    cfg.backend = backend;
    cfg.mongo = Some(metal_auth::MongoConfig {
        database_name: "metal_auth_test".into(),
        allow_non_transactional_standalone: true,
    });
    cfg
}

#[cfg(any(feature = "mysql", feature = "mongodb"))]
async fn served_totp_verify_status(auth: &mut Auth) -> StatusCode {
    let req = Request::builder()
        .uri("/auth/totp/verify")
        .method(Method::POST)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .unwrap();
    auth.router.call(req).await.unwrap().status()
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_store_builds_router() {
    let pool = sqlx::MySqlPool::connect_lazy("mysql://user:pass@localhost:3306/metal_auth_test")
        .expect("lazy mysql pool");
    let store: std::sync::Arc<dyn metal_auth::DatabaseStore> =
        std::sync::Arc::new(metal_auth::MySqlStore::new(pool));
    let state = AppState::new_with_store(
        store,
        non_postgres_router_config(
            metal_auth::DatabaseBackend::Mysql,
            "mysql://user:pass@localhost:3306/metal_auth_test",
        ),
    )
    .expect("mysql state without connecting");
    assert_eq!(state.store().backend(), metal_auth::DatabaseBackend::Mysql);
    let mut auth = Auth::from_state(state).expect("mysql config builds the app");
    assert_eq!(
        served_totp_verify_status(&mut auth).await,
        StatusCode::BAD_REQUEST
    );
}

#[cfg(feature = "mongodb")]
#[tokio::test]
async fn mongo_store_builds_router() {
    let client = mongodb::Client::with_uri_str("mongodb://localhost:27017/metal_auth_test")
        .await
        .expect("mongo client construction");
    let store: std::sync::Arc<dyn metal_auth::DatabaseStore> = std::sync::Arc::new(
        metal_auth::MongoStore::new(client, "metal_auth_test", false, true),
    );
    let state = AppState::new_with_store(
        store,
        non_postgres_router_config(
            metal_auth::DatabaseBackend::Mongodb,
            "mongodb://localhost:27017/metal_auth_test",
        ),
    )
    .expect("mongo state without connecting");
    assert_eq!(
        state.store().backend(),
        metal_auth::DatabaseBackend::Mongodb
    );
    let mut auth = Auth::from_state(state).expect("mongo config builds the app");
    assert_eq!(
        served_totp_verify_status(&mut auth).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_facade_and_router_boot() {
    let cfg = test_config();

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let state = AppState::new(pool, cfg).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    // 1. Unknown route returns 404 with standardized error response envelope
    let req = Request::builder()
        .uri("/unknown-route")
        .method(Method::GET)
        .body(Body::empty())
        .unwrap();

    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let err_envelope: ErrorResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(err_envelope.code, ErrorCode::NotFound);
    assert_eq!(err_envelope.message, "Not found");

    // 2. Preflight OPTIONS request handled by CORS layer
    let preflight_req = Request::builder()
        .uri("/auth/session")
        .method(Method::OPTIONS)
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();

    let preflight_resp = auth.router.call(preflight_req).await.unwrap();
    assert_eq!(preflight_resp.status(), StatusCode::OK);
    assert_eq!(
        preflight_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        preflight_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );

    // 3. Denied origin returns no CORS allow header
    let denied_req = Request::builder()
        .uri("/auth/session")
        .method(Method::OPTIONS)
        .header(header::ORIGIN, "https://unauthorized-origin.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .body(Body::empty())
        .unwrap();

    let denied_resp = auth.router.call(denied_req).await.unwrap();
    assert!(
        denied_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_new_fails_gracefully_on_invalid_db() {
    let cfg = Config {
        database_url: "postgres://invalid_user:invalid_pass@127.0.0.1:54329/nonexistent".into(),
        ..test_config()
    };

    let result = Auth::new(cfg).await;
    assert!(matches!(result, Err(AppError::DatabaseUnavailable(_))));
}

/// Needs a reachable database: the pool is built before the construction guard runs.
#[tokio::test]
#[cfg(feature = "postgres")]
async fn auth_new_rejects_verification_without_a_sender() {
    dotenvy::dotenv().ok();
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set: DB-backed tests require a live database");
    let cfg = Config {
        database_url: url,
        // The secure default: verification required, dispatcher without a sender.
        auth: AppConfig::default(),
        ..test_config()
    };

    let result = Auth::new(cfg).await;
    assert!(
        matches!(
            result,
            Err(AppError::Config(ConfigError::InvalidValue {
                field: "require_email_verification",
                ..
            }))
        ),
        "the secure default without a mailer must not boot"
    );
}

/// Needs a reachable database: the pool is built before the construction guard runs.
#[tokio::test]
#[cfg(feature = "postgres")]
async fn auth_with_dispatcher_accepts_a_sender_when_verification_is_on() {
    dotenvy::dotenv().ok();
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set: DB-backed tests require a live database");
    let cfg = Config {
        database_url: url,
        auth: AppConfig::default(),
        ..test_config()
    };
    // Blocking mode: no outbox worker against the shared database.
    let dispatcher = std::sync::Arc::new(EmailDispatcher::new_blocking(
        Some(std::sync::Arc::new(metal_auth::NoopEmailSender)),
        std::time::Duration::from_secs(1),
    ));

    let auth = Auth::with_dispatcher(cfg, dispatcher)
        .await
        .expect("a sender-bearing dispatcher satisfies the verification requirement");
    let _ = auth.into_router();
}

#[test]
fn test_facade_re_exported_models_contract() {
    let now = Utc::now();
    let uid = Uuid::new_v4();

    let user = User {
        id: uid,
        email: "bob@example.com".into(),
        password_hash: "$argon2id$v=19$m=65536,t=3,p=4$dummy".into(),
        email_verified: false,
        created_at: now,
        updated_at: now,
    };

    let resp_dto: UserResponse = (&user).into();
    assert_eq!(resp_dto.id, uid);
    assert_eq!(resp_dto.email, "bob@example.com");
    assert!(!resp_dto.email_verified);

    let session = Session {
        id: Uuid::new_v4(),
        user_id: uid,
        token_hash: "sha256_hash_here".into(),
        created_at: now,
        last_active_at: now,
        absolute_expires_at: now,
        session_type: "cookie".into(),
        csrf_token: None,
    };
    assert_eq!(session.user_id, uid);
    assert_eq!(session.session_type, "cookie");

    let v_token = VerificationToken {
        token_hash: vec![0u8; 32],
        user_id: uid,
        expires_at: now,
        created_at: now,
    };
    assert_eq!(v_token.user_id, uid);
    assert_eq!(v_token.token_hash.len(), 32);

    let r_token = PasswordResetToken {
        token_hash: vec![1u8; 32],
        user_id: uid,
        expires_at: now,
        created_at: now,
    };
    assert_eq!(r_token.user_id, uid);
    assert_eq!(r_token.token_hash.len(), 32);
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[test]
fn test_facade_re_exported_error_contract() {
    use std::error::Error;

    let not_found = AppError::NotFound;
    let internal = AppError::Internal;

    assert_eq!(not_found.to_string(), "not found");
    assert_eq!(internal.to_string(), "internal error");

    assert_eq!(ErrorCode::NotFound, ErrorCode::NotFound);
    let resp = ErrorResponse {
        code: ErrorCode::NotFound,
        message: "Not found".to_string(),
    };
    assert_eq!(resp.code, ErrorCode::NotFound);

    let cfg_err = ConfigError::MissingEnvVar("DATABASE_URL");
    assert_eq!(
        cfg_err.to_string(),
        "missing environment variable: DATABASE_URL"
    );

    let unicode_err = ConfigError::NonUnicodeEnvVar("DATABASE_URL");
    assert_eq!(
        unicode_err.to_string(),
        "environment variable is not valid unicode: DATABASE_URL"
    );

    let parse_err: Result<u16, _> = "invalid-port".parse();
    let port_err = ConfigError::InvalidPort(parse_err.unwrap_err());
    assert_eq!(port_err.to_string(), "invalid port");
    assert!(port_err.source().is_some());

    let origin_err = ConfigError::InvalidOrigin {
        value: "bad\norigin".to_string(),
        source: axum::http::HeaderValue::from_str("bad\norigin").unwrap_err(),
    };
    assert_eq!(origin_err.to_string(), "invalid CORS origin: bad\norigin");
    assert!(origin_err.source().is_some());

    let method_err = ConfigError::InvalidMethod {
        value: "BAD METHOD".to_string(),
        source: axum::http::Method::from_str("BAD METHOD").unwrap_err(),
    };
    assert_eq!(method_err.to_string(), "invalid CORS method: BAD METHOD");
    assert!(method_err.source().is_some());

    let header_err = ConfigError::InvalidHeader {
        value: "Bad Header".to_string(),
        source: axum::http::header::HeaderName::from_str("Bad Header").unwrap_err(),
    };
    assert_eq!(header_err.to_string(), "invalid CORS header: Bad Header");
    assert!(header_err.source().is_some());

    let app_cfg_err = AppError::Config(ConfigError::MissingEnvVar("DATABASE_URL"));
    assert_eq!(app_cfg_err.to_string(), "configuration error");
    assert!(app_cfg_err.source().is_some());

    let app_db_err = AppError::Database(sqlx::Error::RowNotFound.into());
    assert_eq!(app_db_err.to_string(), "database error");
    assert!(app_db_err.source().is_some());

    let app_db_unavail = AppError::DatabaseUnavailable(sqlx::Error::PoolTimedOut.into());
    assert_eq!(app_db_unavail.to_string(), "database unavailable");
    assert!(app_db_unavail.source().is_some());
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_boot_fails_fast_on_invalid_cors() {
    let cfg = Config {
        allowed_origins: vec!["invalid\norigin".into()],
        ..test_config()
    };

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    // Bootstrap rejects the config before a router or pool can be used.
    let result = AppState::new(pool, cfg);
    assert!(matches!(
        result,
        Err(AppError::Config(ConfigError::InvalidOrigin { ref value, .. })) if value == "invalid\norigin"
    ));
}

#[cfg(feature = "postgres")]
fn oauth_enabled_test_config() -> Config {
    let mut cfg = test_config();
    cfg.oauth.state_secret = "01234567890123456789012345678901".to_string();
    cfg.oauth.providers.insert(
        "google".to_string(),
        ProviderConfig {
            client_id: "google-id".to_string(),
            client_secret: "google-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/oauth/google/callback".to_string(),
            scopes: vec![],
            enabled: true,
            team_id: None,
            key_id: None,
            private_key: None,
            ..Default::default()
        },
    );
    cfg
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_boot_with_oauth_enabled_serves_initiate() {
    let cfg = oauth_enabled_test_config();

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let state = AppState::new(pool, cfg).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let req = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::POST)
        .body(Body::empty())
        .unwrap();

    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_json_on_both_mounts() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    for path in ["/auth/oauth/google", "/api/auth/oauth/google"] {
        let req = Request::builder()
            .uri(path)
            .method(Method::POST)
            .header(header::ACCEPT, "application/json")
            .body(Body::empty())
            .unwrap();
        let resp = auth.router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "path {path}"
        );
        assert!(
            resp.headers().get(header::LOCATION).is_none(),
            "path {path} must not redirect on the JSON arm"
        );
        let state_cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("oauth_state="))
            .expect("state cookie set on initiate")
            .trim_start_matches("oauth_state=")
            .split(';')
            .next()
            .expect("oauth_state cookie value")
            .to_owned();

        let body_bytes = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(
            parsed.as_object().expect("JSON object body").len(),
            1,
            "path {path} must return a single-key body"
        );
        let authorize_url = parsed["authorize_url"]
            .as_str()
            .expect("authorize_url in JSON body");
        assert!(
            authorize_url.starts_with("https://accounts.google.com/"),
            "path {path}: {authorize_url}"
        );
        let state_param = authorize_url
            .split("state=")
            .nth(1)
            .expect("state param in authorize_url")
            .split('&')
            .next()
            .expect("state value");
        assert!(!state_param.is_empty(), "path {path}: empty state");
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let payload_b64 = state_cookie
            .split('.')
            .next()
            .expect("signed payload in oauth_state cookie");
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("oauth_state payload is base64url");
        let payload: serde_json::Value =
            serde_json::from_slice(&payload_bytes).expect("oauth_state payload is JSON");
        assert_eq!(
            payload["t"].as_str(),
            Some(state_param),
            "path {path}: cookie token must equal state param"
        );
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_split_accept_fields_return_json() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    // Two Accept fields: text/html first must not mask application/json second.
    let req = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::POST)
        .header(header::ACCEPT, "text/html")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::LOCATION).is_none());
    assert!(
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|v| v.to_str().unwrap_or("").starts_with("oauth_state=")),
        "split Accept JSON initiate must set the state cookie"
    );
    let body_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let authorize_url = parsed["authorize_url"]
        .as_str()
        .expect("authorize_url in JSON body");
    assert!(
        authorize_url.starts_with("https://accounts.google.com/"),
        "{authorize_url}"
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_non_json_accepts_redirect() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    for accept in [
        None,
        Some("text/html"),
        Some("application/jsonx"),
        Some("text/plain;note=application/json"),
    ] {
        let mut builder = Request::builder()
            .uri("/auth/oauth/google")
            .method(Method::POST);
        if let Some(accept) = accept {
            builder = builder.header(header::ACCEPT, accept);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = auth.router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND, "accept {accept:?}");
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("Location on redirect arm");
        assert!(
            location.starts_with("https://accounts.google.com/"),
            "accept {accept:?}: {location}"
        );
        assert!(
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap_or("").starts_with("oauth_state=")),
            "accept {accept:?} must set the state cookie"
        );
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_json_oversized_redirect_url_same_envelope() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let oversized = format!("/{}", "a".repeat(4096));
    let req = Request::builder()
        .uri(format!("/auth/oauth/google?redirect_url={oversized}"))
        .method(Method::POST)
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["code"], "VALIDATION_ERROR");
    assert!(parsed.get("authorize_url").is_none());
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_rejects_get_on_both_mounts() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    for path in ["/auth/oauth/google", "/api/auth/oauth/google"] {
        let req = Request::builder()
            .uri(path)
            .method(Method::GET)
            .body(Body::empty())
            .unwrap();
        let resp = auth.router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "path {path}");
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "path {path} must advertise POST only"
        );
        assert!(
            resp.headers().get(header::LOCATION).is_none(),
            "path {path}"
        );
        assert!(
            resp.headers().get_all(header::SET_COOKIE).iter().all(|v| v
                .to_str()
                .map(|s| !s.starts_with("oauth_state="))
                .unwrap_or(true)),
            "path {path} must not issue a state cookie"
        );
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_sets_state_cookie_attributes() {
    let cfg = oauth_enabled_test_config();
    assert!(cfg.session.cookie_secure, "precondition: secure cookies");

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let state = AppState::new(pool, cfg).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let req = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::POST)
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);

    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("oauth_state="))
        .expect("state cookie set on initiate");

    for attribute in [
        "Path=/",
        "Max-Age=600",
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
    ] {
        assert!(
            cookie.contains(attribute),
            "state cookie missing {attribute}: {cookie}"
        );
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_routes_emit_no_store_on_both_mounts() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    for path in ["/auth/oauth/google", "/api/auth/oauth/google"] {
        let req = Request::builder()
            .uri(path)
            .method(Method::POST)
            .body(Body::empty())
            .unwrap();
        let resp = auth.router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND, "path {path}");
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store",
            "path {path} must not be cached"
        );
        assert_eq!(resp.headers().get(header::PRAGMA).unwrap(), "no-cache");
    }
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_preflight_options_on_oauth_route() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let req = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::OPTIONS)
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    // OPTIONS is exempt from the no-store cache controls.
    assert!(resp.headers().get(header::CACHE_CONTROL).is_none());

    let denied = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::OPTIONS)
        .header(header::ORIGIN, "https://unauthorized-origin.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(denied).await.unwrap();
    assert!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_oauth_initiate_rejects_oversized_redirect_url() {
    let pool = PgPool::connect_lazy("postgres://user:pass@localhost:5432/metal_auth_test")
        .expect("lazy pool creation");
    let state = AppState::new(pool, oauth_enabled_test_config()).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let oversized = format!("/{}", "a".repeat(4096));
    let req = Request::builder()
        .uri(format!("/auth/oauth/google?redirect_url={oversized}"))
        .method(Method::POST)
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let err_envelope: ErrorResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(err_envelope.code, ErrorCode::ValidationError);

    // A short redirect still flows through to the provider.
    let req = Request::builder()
        .uri("/auth/oauth/google?redirect_url=%2Fdashboard")
        .method(Method::POST)
        .body(Body::empty())
        .unwrap();
    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_boot_with_oauth_disabled_fails_oauth_route_per_request() {
    let cfg = test_config();

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let state = AppState::new(pool, cfg).unwrap();
    let mut auth = Auth::from_state(state).unwrap();

    let req = Request::builder()
        .uri("/auth/oauth/google")
        .method(Method::POST)
        .body(Body::empty())
        .unwrap();

    let resp = auth.router.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    let err_envelope: ErrorResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(err_envelope.code, ErrorCode::OAuthProviderNotFound);
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_boot_fails_fast_on_invalid_oauth_secret() {
    let mut cfg = test_config();
    cfg.oauth.state_secret = "short".to_string();
    cfg.oauth.providers.insert(
        "google".to_string(),
        ProviderConfig {
            client_id: "google-id".to_string(),
            client_secret: "google-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/oauth/google/callback".to_string(),
            scopes: vec![],
            enabled: true,
            team_id: None,
            key_id: None,
            private_key: None,
            ..Default::default()
        },
    );

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    // Bootstrap rejects the config before a router or pool can be used.
    let result = AppState::new(pool, cfg);
    assert!(matches!(
        result,
        Err(AppError::Config(ConfigError::InvalidValue { field, .. })) if field == "oauth.state_secret"
    ));
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_boot_rejects_sync_email_dispatch() {
    let cfg = Config {
        async_email_dispatch: false,
        ..test_config()
    };

    let pool = PgPool::connect_lazy(&cfg.database_url).expect("lazy pool creation");
    let result = AppState::new(pool, cfg);
    assert!(matches!(
        result,
        Err(AppError::Config(ConfigError::InvalidValue {
            field: "ASYNC_EMAIL_DISPATCH",
            ..
        }))
    ));
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_new_fails_fast_on_invalid_cors_before_db() {
    let cfg = Config {
        database_url: "postgres://localhost/test".into(),
        allowed_origins: vec!["invalid\norigin".into()],
        ..test_config()
    };

    let result = Auth::new(cfg).await;
    assert!(matches!(
        result,
        Err(AppError::Config(ConfigError::InvalidOrigin { ref value, .. })) if value == "invalid\norigin"
    ));
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_auth_new_fails_with_database_error_on_malformed_url() {
    let cfg = Config {
        database_url: "postgres://localhost/test?sslmode=bogus".into(),
        ..test_config()
    };

    let result = Auth::new(cfg).await;
    assert!(matches!(result, Err(AppError::Database(_))));
}

#[tokio::test]
async fn test_auth_new_fails_with_config_error_on_missing_scheme() {
    let cfg = Config {
        database_url: "not-a-valid-database-url".into(),
        ..test_config()
    };

    let result = Auth::new(cfg).await;
    assert!(matches!(
        result,
        Err(AppError::Config(ConfigError::InvalidValue {
            field: "database_url",
            ..
        }))
    ));
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn state_auth_config_is_derived_from_config() {
    let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
    let auth = AppConfig {
        argon2_m_cost: 19456,
        argon2_t_cost: 2,
        argon2_p_cost: 1,
        ..test_config().auth
    };
    let cfg = Config {
        auth: auth.clone(),
        ..test_config()
    };
    let state = AppState::new(pool.clone(), cfg).expect("valid AppState");
    assert_eq!(state.auth_config().as_ref(), &auth);
    assert_eq!(state.auth_config().as_ref(), &state.config.auth);
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn invalid_auth_config_is_rejected_by_every_constructor() {
    let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool");
    let invalid = || Config {
        auth: AppConfig {
            argon2_m_cost: 100,
            ..AppConfig::default()
        },
        ..test_config()
    };

    assert!(matches!(
        AppState::new(pool.clone(), invalid()),
        Err(AppError::Config(_))
    ));
    assert!(matches!(
        AppState::with_configs_and_dispatcher(pool.clone(), invalid(), None),
        Err(AppError::Config(_))
    ));

    let dispatcher = std::sync::Arc::new(EmailDispatcher::new(
        None,
        std::time::Duration::from_secs(1),
    ));
    assert!(matches!(
        AppState::with_dispatcher(pool, invalid(), dispatcher),
        Err(AppError::Config(_))
    ));
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn new_with_store_rejects_store_backend_mismatch() {
    let mut cfg = test_config();
    cfg.database_url = "mysql://user:pass@localhost:3306/metal_auth_test".into();
    cfg.backend = metal_auth::DatabaseBackend::Mysql;

    let pool = PgPool::connect_lazy("postgres://localhost/test").expect("lazy pool creation");
    let store: std::sync::Arc<dyn metal_auth::DatabaseStore> =
        std::sync::Arc::new(metal_auth::PostgresStore::new(pool));
    let err = AppState::new_with_store(store, cfg).unwrap_err();
    assert!(
        matches!(
            err,
            AppError::Config(ConfigError::InvalidValue {
                field: "backend",
                ..
            })
        ),
        "store/backend mismatch must fail fast, got {err:?}"
    );
}

#[cfg(feature = "mongodb")]
#[tokio::test]
async fn new_with_store_accepts_mongo_store() {
    let mut cfg = test_config();
    cfg.database_url = "mongodb://localhost:27017/metal_auth_test".into();
    cfg.backend = metal_auth::DatabaseBackend::Mongodb;
    cfg.mongo = Some(metal_auth::MongoConfig {
        database_name: "metal_auth_test".into(),
        allow_non_transactional_standalone: true,
    });

    let client = mongodb::Client::with_uri_str(&cfg.database_url)
        .await
        .expect("mongo client construction");
    let store: std::sync::Arc<dyn metal_auth::DatabaseStore> = std::sync::Arc::new(
        metal_auth::MongoStore::new(client, "metal_auth_test", false, true),
    );
    let state =
        AppState::new_with_store(store, cfg).expect("mongo store construction without connecting");
    assert_eq!(
        state.store().backend(),
        metal_auth::DatabaseBackend::Mongodb
    );
}

#[tokio::test]
#[cfg(feature = "postgres")]
async fn test_migration_applies_on_fresh_db_schema() {
    dotenvy::dotenv().ok();
    // A missing DATABASE_URL fails here: returning early would report a
    // false-green suite with zero assertions executed.
    let url = match std::env::var("DATABASE_URL") {
        Ok(val) => val,
        Err(std::env::VarError::NotPresent) => {
            panic!("DATABASE_URL must be set: DB-backed tests require a live database")
        }
        Err(e) => panic!("invalid DATABASE_URL environment variable: {e}"),
    };

    let base_pool = sqlx::PgPool::connect(&url)
        .await
        .expect("connect to base database");

    let schema_name = format!("test_schema_{}", Uuid::new_v4().simple());

    // Create fresh isolated schema
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{schema_name}\""
    )))
    .execute(&base_pool)
    .await
    .expect("create isolated test schema");

    // Connect with a pool whose connections have search_path set to the fresh schema
    let test_schema = schema_name.clone();
    let schema_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            let s = test_schema.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SET search_path TO \"{s}\", public"
                )))
                .execute(conn)
                .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("connect to isolated test schema pool");

    // Run migrations and assertions inside a captured task so failures do not bypass teardown
    let test_schema_pool = schema_pool.clone();
    let test_base_pool = base_pool.clone();
    let test_schema_name = schema_name.clone();

    let test_task = tokio::spawn(async move {
        let migrator = sqlx::migrate!("./migrations");

        // 1. Initial migration run from scratch on fresh schema
        migrator
            .run(&test_schema_pool)
            .await
            .map_err(|e| format!("migrations must apply cleanly on fresh schema: {e}"))?;

        // 2. Assert core domain tables were created in the fresh schema
        let table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $1 AND table_name IN ('users', 'sessions', 'verification_tokens', 'password_reset_tokens', '_sqlx_migrations')",
        )
        .bind(&test_schema_name)
        .fetch_one(&test_base_pool)
        .await
        .map_err(|e| format!("query tables in test schema: {e}"))?;

        if table_count != 5 {
            return Err(format!(
                "expected 5 migrated tables in fresh schema, found {table_count}"
            ));
        }

        // 3. Idempotency assertion: re-running migrations on the same schema must succeed without error
        migrator.run(&test_schema_pool).await.map_err(|e| {
            format!("re-running migrations must be idempotent and succeed without error: {e}")
        })?;

        Ok::<(), String>(())
    });

    let test_res = test_task.await;

    // Cleanup: explicitly close isolated schema pool and unconditionally drop schema
    schema_pool.close().await;
    let cleanup_res = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema_name}\" CASCADE"
    )))
    .execute(&base_pool)
    .await;

    match test_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{err}"),
        Err(join_err) => match join_err.try_into_panic() {
            Ok(panic_payload) => std::panic::resume_unwind(panic_payload),
            Err(e) => panic!("test task cancelled or failed: {e}"),
        },
    }

    cleanup_res.expect("clean up test schema");
}
