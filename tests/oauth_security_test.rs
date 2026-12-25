mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::Utc;
use common::*;
use metal_auth::{
    AppleProvider, DiscordProvider, ErrorCode, FacebookProvider, GoogleProvider, MicrosoftProvider,
    OAuthProvider, OAuthService, ProviderConfig, SessionService, User, XProvider,
};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
        install_global_log_sink();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(TestLogWriter(buf.clone()))
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        // Repairs callsites cached as `never` before the global sink existed.
        tracing::callsite::rebuild_interest_cache();
        Self { buf, _guard: guard }
    }

    fn text(&self) -> String {
        String::from_utf8(self.buf.lock().unwrap().clone()).unwrap_or_default()
    }
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(cookie_part) = s.split(';').next()
        {
            let mut parts = cookie_part.splitn(2, '=');
            if let (Some(k), Some(v)) = (parts.next(), parts.next())
                && k.trim() == name
            {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn extract_state_from_location(headers: &HeaderMap) -> String {
    let loc = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location header present");
    let state_part = loc.split("state=").nth(1).expect("state in location query");
    state_part
        .split('&')
        .next()
        .expect("state parameter value")
        .to_string()
}

async fn setup_oauth_test_app(
    providers: HashMap<String, Arc<dyn OAuthProvider>>,
) -> Option<TestApp> {
    let mut app = setup_test_app().await?;
    let mut cfg = app.state.config.clone();
    cfg.oauth.state_secret = "01234567890123456789012345678901".to_string();
    let cfg_arc = Arc::new(cfg.clone());
    let session_service = Arc::new(SessionService::new(
        Arc::clone(&app.state.store),
        Arc::clone(&cfg_arc),
    ));
    let oauth_service = Arc::new(OAuthService::with_providers(
        Arc::clone(&app.state.store),
        cfg_arc,
        session_service.clone(),
        Arc::clone(&app.state.totp_service),
        providers,
        app.state.store().shared_state_store(),
    ));

    app.state.config = cfg;
    app.state.session_service = session_service;
    app.state.oauth_service = oauth_service;
    app.router = metal_auth::handler::create_router(app.state.clone()).unwrap();
    Some(app)
}

#[tokio::test]
async fn test_security_pre_hijacking_unverified_provider_email() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let victim_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-at-unverified",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "attacker-sub-999",
            "email": victim_email,
            "email_verified": false, // UNVERIFIED email from provider
            "name": "Attacker"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // Initiate
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // Callback
    let callback_uri = format!("/auth/oauth/google/callback?code=some_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthEmailUnverified));
    assert_eq!(
        resp.json()["message"],
        "oauth provider email is not verified"
    );

    // Assert oauth_state cookie was cleared
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some("".to_string())
    );

    // Assert zero records inserted in users or oauth_accounts
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&victim_email)
        .fetch_one(app.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);

    let link_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE provider_user_id = $1")
            .bind("attacker-sub-999")
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert_eq!(link_count, 0);
}

#[tokio::test]
async fn test_security_pre_hijacking_collision_unverified_local_account() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let victim_email = dynamic_email();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // Pre-create unverified local account
    let victim_id = uuid::Uuid::new_v4();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(victim_id)
    .bind(&victim_email)
    .bind("victim_known_password_hash")
    .bind(false) // UNVERIFIED local account
    .bind(now)
    .bind(now)
    .execute(app.pool())
    .await
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-at-attacker",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "attacker-google-sub",
            "email": victim_email,
            "email_verified": true, // Verified at provider
            "name": "Attacker"
        })))
        .mount(&server)
        .await;

    // Initiate
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // Callback
    let callback_uri = format!("/auth/oauth/google/callback?code=atk_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthAccountLinkConflict));
    assert_eq!(
        resp.json()["message"],
        "cannot link oauth identity to unverified local account"
    );

    // Assert victim password and state were not modified
    let victim_row: User = sqlx::query_as::<_, User>(
        "SELECT id, email, password_hash, email_verified, created_at, updated_at FROM users WHERE id = $1",
    )
    .bind(victim_id)
    .fetch_one(app.pool())
    .await
    .unwrap();
    assert_eq!(victim_row.password_hash, "victim_known_password_hash");
    assert!(!victim_row.email_verified);

    // Assert zero links in oauth_accounts
    let link_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1")
            .bind(victim_id)
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert_eq!(link_count, 0);

    // Assert state cookie cleared
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some("".to_string())
    );
}

#[tokio::test]
async fn test_security_anti_enumeration_unusable_password() {
    let _guard = DB_LOCK.lock().await;

    let Some(app) = setup_test_app().await else {
        return;
    };

    let test_email = dynamic_email();
    let user_id = uuid::Uuid::new_v4();
    let now = Utc::now();

    // Create user with unusable password hash (OAuth-only account)
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(user_id)
    .bind(&test_email)
    .bind("$unusable$oauth$")
    .bind(true)
    .bind(now)
    .bind(now)
    .execute(app.pool())
    .await
    .unwrap();

    // Attempt password login against this user
    let login_body = serde_json::json!({
        "email": test_email,
        "password": "AttemptPassword123!",
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&login_body).unwrap()))
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));
    assert_eq!(resp.json()["message"], "Invalid email or password");
}

#[tokio::test]
async fn test_security_external_callback_csrf_exemption() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let apple_cfg = ProviderConfig {
        client_id: "apple-id".to_string(),
        client_secret: "apple-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/apple/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let apple = AppleProvider::with_endpoints(
        &apple_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/jwks", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("apple".to_string(), Arc::new(apple));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // Make request to POST /auth/oauth/apple/callback with session cookie but WITHOUT x-csrf-token header
    // Should NOT return CSRF_TOKEN_MISSING (403), but evaluate OAuth state (returning OAUTH_STATE_INVALID since state is missing)
    let form_body = "code=test_code&state=bad_state";
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/apple/callback")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(
            header::COOKIE,
            format!(
                "{}=some_active_session_cookie",
                app.state.config.session.cookie_name
            ),
        )
        .body(Body::from(form_body))
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_ne!(
        resp.error_code(),
        Some(ErrorCode::CsrfTokenMissing),
        "external callback POST must be exempt from double-submit CSRF checks"
    );
    assert_eq!(
        resp.error_code(),
        Some(ErrorCode::OAuthStateInvalid),
        "state must be evaluated"
    );
}

#[tokio::test]
async fn test_security_oauth_state_tampering_and_fixation() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Missing state param
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?code=some_code")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, "oauth_state=some_cookie")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthStateInvalid));
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some("".to_string())
    );

    // 2. Missing cookie header
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?code=some_code&state=valid_looking_token")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthStateInvalid));

    // 3. Tampered state cookie HMAC
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // Tamper with cookie
    let tampered_cookie = format!("{state_cookie}tampered");
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/auth/oauth/google/callback?code=some_code&state={state_token}"
        ))
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={tampered_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthStateInvalid));
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some("".to_string())
    );

    // 4. Mismatched state token (cookie valid for token A, query passes token B)
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?code=some_code&state=mismatched_token_b")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthStateInvalid));
}

#[tokio::test]
async fn test_security_pkce_exchange_failure() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    // Token exchange returns 400 Bad Request (e.g. invalid code or code_verifier mismatch)
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "error_description": "PKCE verification failed"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/auth/oauth/google/callback?code=bad_grant_code&state={state_token}"
        ))
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthProviderError));
    assert_eq!(resp.json()["message"], "oauth provider error");
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some("".to_string())
    );
}

#[tokio::test]
async fn test_security_open_redirect_attempts_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-redir-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "google-redir-001",
            "email": test_email,
            "email_verified": true,
            "name": "Redir User"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let hostile_redirects = [
        "//evil.com",
        "/\\evil.com",
        "https://evil.com/phish",
        "/path with space",
        "/path\twith\ttab",
        "/path\rnewline",
        "/path\nnewline",
        "/back\\slash",
    ];

    for (idx, target) in hostile_redirects.iter().enumerate() {
        let client_ip = format!("192.0.2.{}", idx + 1);
        let uri = format!("/auth/oauth/google?redirect_url={}", percent_encode(target));
        let req = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("x-forwarded-for", &client_ip)
            .body(Body::empty())
            .unwrap();
        let resp = app.dispatch(req).await;
        let state_token = extract_state_from_location(&resp.headers);
        let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

        // Browser callback -> Location header must be sanitized to "/"
        let callback_uri =
            format!("/auth/oauth/google/callback?code=good_code&state={state_token}");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&callback_uri)
            .header("x-forwarded-for", &client_ip)
            .header(header::COOKIE, format!("oauth_state={state_cookie}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.dispatch(req).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.header(header::LOCATION.as_str()),
            Some("/"),
            "hostile redirect {target} must be sanitized to /"
        );
    }
}

#[tokio::test]
async fn test_security_unknown_provider_returns_404() {
    let _guard = DB_LOCK.lock().await;

    let Some(app) = setup_test_app().await else {
        return;
    };

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/unknown")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthProviderNotFound));
    assert_eq!(resp.json()["message"], "oauth provider not found");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/unknown/callback?code=c&state=s")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthProviderNotFound));
}

#[tokio::test]
async fn test_security_replay_protection() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "replay-at-test",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "replay-user-sub",
            "email": test_email,
            "email_verified": true,
            "name": "Replay User"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Initiate flow
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 2. First callback execution: succeeds
    let callback_uri = format!("/auth/oauth/google/callback?code=good_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Second callback execution (replay attempt with same state token and original cookie)
    let req_replay = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp_replay = app.dispatch(req_replay).await;
    assert_eq!(resp_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp_replay.error_code(), Some(ErrorCode::OAuthStateInvalid));
}

#[tokio::test]
async fn test_security_zero_secret_leakage_in_tracing_logs() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let log_scope = TestLogScope::new();

    let canary_access_token = "canary_access_token_super_secret_998877";
    let canary_refresh_token = "canary_refresh_token_super_secret_112233";
    let canary_client_secret = "canary_client_secret_super_secret_445566";
    let canary_auth_code = "canary_authorization_code_super_secret_778899";
    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": canary_access_token,
            "refresh_token": canary_refresh_token,
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "leak-audit-sub-001",
            "email": test_email,
            "email_verified": true,
            "name": "Audit User"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: canary_client_secret.to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Initiate flow
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google?redirect_url=/dashboard")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 2. Callback flow
    let callback_uri =
        format!("/auth/oauth/google/callback?code={canary_auth_code}&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let logs = log_scope.text();

    // Assert that tracing events were logged
    assert!(
        logs.contains("oauth_initiate"),
        "oauth_initiate event should be recorded in logs"
    );
    assert!(
        logs.contains("oauth_callback_success") || logs.contains("oauth_user_created"),
        "oauth callback success events should be recorded in logs"
    );

    // Strict zero leakage audit
    assert!(
        !logs.contains(canary_access_token),
        "access token leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(canary_refresh_token),
        "refresh token leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(canary_client_secret),
        "client secret leaked in tracing logs: {logs}"
    );
    assert!(
        !logs.contains(canary_auth_code),
        "authorization code leaked in tracing logs: {logs}"
    );
}

#[tokio::test]
async fn test_security_callback_post_body_over_limit_rejected() {
    let _guard = DB_LOCK.lock().await;

    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };

    let oversized = format!("code={}&state=x", "a".repeat(metal_auth::OAUTH_BODY_LIMIT));
    assert!(oversized.len() > metal_auth::OAUTH_BODY_LIMIT);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/apple/callback")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(oversized))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "callback POST must be capped at OAUTH_BODY_LIMIT"
    );
}

// The link endpoint sits behind require_auth + csrf_middleware, so the oversized
// body must be sent by an authenticated, CSRF-bearing request to reach the cap.
#[tokio::test]
async fn test_security_link_post_body_over_limit_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "google-link-body-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": format!("goog-link-body-{}", Uuid::new_v4()),
            "email": email,
            "email_verified": true,
            "name": "Link Body"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Log in to obtain a session and CSRF pair.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    let callback_uri = format!("/auth/oauth/google/callback?code=gcode&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let session_cookie_name = app.state.config.session.cookie_name.clone();
    let session_cookie = extract_cookie_value(&resp.headers, &session_cookie_name).unwrap();
    let csrf_cookie = extract_cookie_value(&resp.headers, "csrf_token").unwrap();
    let cookie_header = format!(
        "{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}; oauth_state={state_cookie}"
    );

    let link_request = |body: Vec<u8>| {
        Request::builder()
            .method(Method::POST)
            .uri("/auth/oauth/google/link")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-csrf-token", &csrf_cookie)
            .header(header::COOKIE, &cookie_header)
            .body(Body::from(body))
            .unwrap()
    };

    // 2. Control: auth + CSRF pass, so only the body size decides the status.
    let control = serde_json::to_vec(&serde_json::json!({ "code": "x", "state": "x" })).unwrap();
    let resp = app.dispatch(link_request(control)).await;
    assert!(
        matches!(
            resp.status(),
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
        ),
        "control request must clear auth and CSRF, got {}",
        resp.status()
    );

    // 3. Oversized JSON body trips the route-scoped DefaultBodyLimit.
    let oversized = serde_json::to_vec(
        &serde_json::json!({ "code": "a".repeat(metal_auth::OAUTH_BODY_LIMIT), "state": "x" }),
    )
    .unwrap();
    assert!(oversized.len() > metal_auth::OAUTH_BODY_LIMIT);

    let resp = app.dispatch(link_request(oversized)).await;
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "link POST must be capped at OAUTH_BODY_LIMIT"
    );
}

#[tokio::test]
async fn test_security_callback_post_for_non_apple_provider_processed() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "google-form-post-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": format!("google-form-post-{}", uuid::Uuid::new_v4()),
            "email": test_email,
            "email_verified": true,
            "name": "Form Post User"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // The POST callback route is provider-agnostic; only Apple needs it in production.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/callback")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::from(format!("code=google_code&state={state_token}")))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.json()["user_id"].is_string());
}

#[tokio::test]
async fn test_security_callback_provider_error_maps_to_502() {
    let _guard = DB_LOCK.lock().await;

    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?error=access_denied&state=irrelevant")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthProviderError));
    assert!(
        resp.header(header::SET_COOKIE.as_str())
            .unwrap_or_default()
            .contains("oauth_state="),
        "provider error must clear the state cookie"
    );
}

#[tokio::test]
async fn test_security_callback_rejects_missing_code_and_state() {
    let _guard = DB_LOCK.lock().await;

    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?state=some_state")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthCodeInvalid));

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/callback?code=some_code")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthStateInvalid));
    assert!(
        resp.header(header::SET_COOKIE.as_str())
            .unwrap_or_default()
            .contains("oauth_state="),
        "state failure must clear the state cookie"
    );
}

#[tokio::test]
async fn test_security_oauth_initiation_requires_csrf_when_session_present() {
    let _guard = DB_LOCK.lock().await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        "https://example.com/auth".to_string(),
        "https://example.com/token".to_string(),
        "https://example.com/userinfo".to_string(),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(dynamic_email())
    .bind("argon2id$somehash")
    .bind(true)
    .execute(app.pool())
    .await
    .unwrap();

    let session_service = SessionService::new(
        Arc::clone(&app.state.store),
        Arc::new(app.state.config.clone()),
    );
    let (session, session_token) = session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .unwrap();
    let csrf = session
        .csrf_token
        .expect("cookie session carries a csrf token");
    let cookie_name = &app.state.config.session.cookie_name;

    // Cross-site GET navigation to link initiation is gone: 405, POST advertised, no state.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/google/link/initiate")
        .header(header::COOKIE, format!("{cookie_name}={session_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        resp.header(header::ALLOW.as_str()),
        Some("POST"),
        "the initiate route must advertise POST only"
    );
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_none());

    // Cross-site link initiation: victim session, no CSRF pair → rejected before minting state.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate")
        .header(header::COOKIE, format!("{cookie_name}={session_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::CsrfTokenMissing));
    assert!(resp.header(header::LOCATION.as_str()).is_none());
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_none());

    // With the session-bound pair the link flow still starts.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate")
        .header("x-csrf-token", &csrf)
        .header(
            header::COOKIE,
            format!("{cookie_name}={session_token}; csrf_token={csrf}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_some());

    // Public login initiation with a live session but no CSRF pair → rejected.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .header(header::COOKIE, format!("{cookie_name}={session_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // CSRF pair without a session carries no authority, so it proceeds
    // as anonymous and initiation still starts.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .header("x-csrf-token", "stale")
        .header(header::COOKIE, "csrf_token=stale")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_some());

    // A planted pair that matches itself but not the session's stored token is rejected.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .header("x-csrf-token", "planted")
        .header(
            header::COOKIE,
            format!("{cookie_name}={session_token}; csrf_token=planted"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::CsrfTokenInvalid));

    // The valid session-bound pair still starts login initiation while a session exists.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .header("x-csrf-token", &csrf)
        .header(
            header::COOKIE,
            format!("{cookie_name}={session_token}; csrf_token={csrf}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_some());

    // Anonymous POST carries no ambient authority and still starts the flow.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn test_security_oauth_initiate_json_csrf_and_auth_gates() {
    let _guard = DB_LOCK.lock().await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/google/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &google_cfg,
        reqwest::Client::new(),
        "https://example.com/auth".to_string(),
        "https://example.com/token".to_string(),
        "https://example.com/userinfo".to_string(),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(dynamic_email())
    .bind("argon2id$somehash")
    .bind(true)
    .execute(app.pool())
    .await
    .unwrap();

    let session_service = SessionService::new(
        Arc::clone(&app.state.store),
        Arc::new(app.state.config.clone()),
    );
    let (session, session_token) = session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .unwrap();
    let csrf = session
        .csrf_token
        .expect("cookie session carries a csrf token");
    let cookie_name = app.state.config.session.cookie_name.clone();

    // JSON Accept does not bypass CSRF: missing pair is rejected before state.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("{cookie_name}={session_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::CsrfTokenMissing));
    assert!(resp.header(header::LOCATION.as_str()).is_none());
    assert!(resp.json().get("authorize_url").is_none());
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_none());

    // Bad pair on the public JSON initiate gets the same envelope as redirect.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .header(header::ACCEPT, "application/json")
        .header("x-csrf-token", "planted")
        .header(
            header::COOKIE,
            format!("{cookie_name}={session_token}; csrf_token=planted"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.error_code(), Some(ErrorCode::CsrfTokenInvalid));
    assert!(resp.json().get("authorize_url").is_none());
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_none());

    // Authenticated link initiation with the valid pair returns JSON + cookie.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate")
        .header(header::ACCEPT, "application/json")
        .header("x-csrf-token", &csrf)
        .header(
            header::COOKIE,
            format!("{cookie_name}={session_token}; csrf_token={csrf}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.header(header::CONTENT_TYPE.as_str()),
        Some("application/json")
    );
    assert!(resp.header(header::LOCATION.as_str()).is_none());
    let authorize_url = resp.json()["authorize_url"]
        .as_str()
        .expect("authorize_url on link JSON initiate");
    assert!(authorize_url.contains("state="), "{authorize_url}");
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_some());

    // Unauthenticated link initiation is rejected in middleware before minting.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate")
        .header(header::ACCEPT, "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::SessionNotFound));
    assert!(resp.json().get("authorize_url").is_none());
    assert!(extract_cookie_value(&resp.headers, "oauth_state").is_none());
}

#[derive(serde::Serialize)]
struct MsMockClaims {
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    sub: String,
    tid: String,
    email: String,
    xms_edov: String,
}

async fn initiate_and_callback(app: &TestApp, provider: &str, code: &str) -> TestResponse {
    let init_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/auth/oauth/{provider}"))
        .body(Body::empty())
        .unwrap();
    let init_resp = app.dispatch(init_req).await;
    assert_eq!(init_resp.status(), StatusCode::FOUND);
    let state_token = extract_state_from_location(&init_resp.headers);
    let state_cookie = extract_cookie_value(&init_resp.headers, "oauth_state").unwrap();

    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/auth/oauth/{provider}/callback?code={code}&state={state_token}"
        ))
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    app.dispatch(cb_req).await
}

#[tokio::test]
async fn test_microsoft_discord_x_callbacks_provision_and_login_facebook_provisioned_unverified() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    const TEST_RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC9JztAtKCKHeqw\nO/NFph+PsTY+DkJrhrvgcnbt9NleRcJ1qPNi6ADQ8y8QCEZPz+GBrKJ57dCJRhqW\nIA8rA9dbm7vlH5wRVOj5M9p3Wt7dGZmDxSPxZ35yzgMhH+Q13j245NW5CbnVRgr8\nxMt3Sdc6ObmcioBAnzzLCA0h2VWJIbbgWdzQb+IWqt+rNjzDlMNCwIowHfsNyLK5\nKPCw4XUCKXKKzsly9XGJp/L1dNVjzSROdu8RZXn/swiAgEZ3hXi564dJcrj+FXsx\nehXGhNnUYKw6QNMKG5bzb0rZuIAEVS4hpkuc6yVVYXBzD6q2HXSjn+FibXRx2wPI\nGbDUTVKJAgMBAAECggEAGNJFHECXsIgse+PiEIm0Ko7+pzYH0URk8xcSNDelLpHI\n6te42InJUaIX0urDD0YgOXwF9ioW62yfoIOkeeiPIh5VkcOMH1odGFaNnIv4Ittx\nIbGE/fCuzzHphzdAIzF+t/yPbzCviiUe2/yXFphB/goFKV2jZtd+isYLsx1p9AyW\nwSXlWpRC0ont8exXVy57QwKamIUJ9Avqkg/OM+BDCJm+YjH/aDXDJ3MbWkQ1HjNx\n7JeZzPO9ILoRoGeZ3KtsNV9DOtpHmKqxOqPcGkphRcL+KXtRXkDfJGj3haRtJXEA\nlJb0kzFfUimSSyja2fxLWg7TwKz+HlB/YfOXkaf8YQKBgQDj2jiGJyD7nnf2/TZ2\nR1BnkjwwYkQrG/HJ0KlGg8jfxS8UahHHeZqSMOU0Bb4Z5jP7TNwyqNMTC2zx35vP\nXZQyyBcZM/yVbQX+/3BsxIv6q2klz/+HiI88hT9nHOURKXdcSA3yYu5y9ZQU96Ib\nwJRe8bxu12S/7dxAQYMht4XiSwKBgQDUhSiG/VLJsLwQGJ4ZurlzOI7mc5tYmr5s\nLurR1fuP+TREDa0BMaPhkq4us7c6G/G+jomjRK+hpEhmVOOu799i+VjRUza4jeWE\nIitGeRZLgmFhXsfCSniqSb+b3GGE8kJfnVwQh66DHgyR4BE4MRiGJVI/W58+xrcm\n/sKR0Fl5+wKBgB8E5FEPHqRirH5JdpKfnsia1erYVeNwiHgrGgBpjH06QPCMiCMZ\n4PsqAOoWJg0sk8MQcaHL7gBXu9spz/JpEPXg25QoyagmEXznlYyZLV1Q3J2zNVxk\nMOvSUBFfk6fEd2VuwcdPxJqN6Dz6gW05yHkse7SzShn+7c8pnAqJC4cFAoGAFqxe\nNoiwXHROnCkENRqGzpQqKswKttlLl58pzllWDXY47UnIO2hgY6CSlMj3s2tnzzzF\n0nVxh31PfBtybyeIXbbckvidzfLVmdNLaqlgh43RdeH2zfPEC+byWl6YyOZPzoOr\nXtga9kIudSHCtIwIYcd5jujnhHsO70oe2A+yfCECgYBSZcbi2qrjyHTahqqWQkx1\nZPvNNEfsMUT+61vwCTCKvtYoFurP1qHMwwGNQU1jb0z66beBq2JzsMs25EopkAJ4\nzzllk6vQJkvzYkPDb9ntLDK7fpM3MeuDlq79VsJKpPhK/GxUDZiXRKnVOx13RXG5\nqaFHQWXrR+Tne43oPjXUXw==\n-----END PRIVATE KEY-----";
    const TEST_RSA_N: &str = "vSc7QLSgih3qsDvzRaYfj7E2Pg5Ca4a74HJ27fTZXkXCdajzYugA0PMvEAhGT8_hgayiee3QiUYaliAPKwPXW5u75R-cEVTo-TPad1re3RmZg8Uj8Wd-cs4DIR_kNd49uOTVuQm51UYK_MTLd0nXOjm5nIqAQJ88ywgNIdlViSG24Fnc0G_iFqrfqzY8w5TDQsCKMB37DciyuSjwsOF1Ailyis7JcvVxiafy9XTVY80kTnbvEWV5_7MIgIBGd4V4ueuHSXK4_hV7MXoVxoTZ1GCsOkDTChuW829K2biABFUuIaZLnOslVWFwcw-qth10o5_hYm10cdsDyBmw1E1SiQ";
    const TEST_RSA_E: &str = "AQAB";
    let tenant = "aaaabbbb-cccc-dddd-eeee-ffffaaaabbbb";

    let ms_email = dynamic_email();
    let now = Utc::now().timestamp();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("kid-1".to_string());
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
    let id_token = jsonwebtoken::encode(
        &header,
        &MsMockClaims {
            iss: format!("https://login.microsoftonline.com/{tenant}/v2.0"),
            aud: "ms-id".to_string(),
            exp: now + 3600,
            iat: now,
            sub: format!("ms-sub-{}", Uuid::new_v4().simple()),
            tid: tenant.to_string(),
            email: ms_email.clone(),
            xms_edov: "1".to_string(),
        },
        &key,
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/ms/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ms-at",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ms/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "kid-1",
                "use": "sig",
                "alg": "RS256",
                "n": TEST_RSA_N,
                "e": TEST_RSA_E
            }]
        })))
        .mount(&server)
        .await;

    let disc_email = dynamic_email();
    Mock::given(method("POST"))
        .and(path("/disc/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "disc-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/disc/users/@me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": format!("disc-{}", Uuid::new_v4().simple()),
            "username": "discuser",
            "email": disc_email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let x_email = dynamic_email();
    Mock::given(method("POST"))
        .and(path("/x/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "x-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/x/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "id": format!("x-{}", Uuid::new_v4().simple()),
                "name": "X User",
                "username": "xuser",
                "confirmed_email": x_email
            }
        })))
        .mount(&server)
        .await;

    let fb_email = dynamic_email();
    Mock::given(method("POST"))
        .and(path("/fb/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fb-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fb/debug_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "is_valid": true,
                "app_id": "fb-id"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fb/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": format!("fb-{}", Uuid::new_v4().simple()),
            "email": fb_email,
            "name": "FB User"
        })))
        .mount(&server)
        .await;

    let ms_cfg = ProviderConfig {
        client_id: "ms-id".to_string(),
        client_secret: "ms-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/microsoft/callback".to_string(),
        enabled: true,
        tenant_id: Some(tenant.to_string()),
        ..Default::default()
    };
    let disc_cfg = ProviderConfig {
        client_id: "disc-id".to_string(),
        client_secret: "disc-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/discord/callback".to_string(),
        enabled: true,
        ..Default::default()
    };
    let x_cfg = ProviderConfig {
        client_id: "x-id".to_string(),
        client_secret: "x-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/x/callback".to_string(),
        enabled: true,
        ..Default::default()
    };
    let fb_cfg = ProviderConfig {
        client_id: "fb-id".to_string(),
        client_secret: "fb-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/facebook/callback".to_string(),
        enabled: true,
        ..Default::default()
    };

    let client = reqwest::Client::new();
    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert(
        "microsoft".to_string(),
        Arc::new(
            MicrosoftProvider::with_endpoints(
                &ms_cfg,
                client.clone(),
                format!("{}/ms/auth", server.uri()),
                format!("{}/ms/token", server.uri()),
                format!("{}/ms/keys", server.uri()),
            )
            .unwrap(),
        ),
    );
    providers.insert(
        "discord".to_string(),
        Arc::new(
            DiscordProvider::with_endpoints(
                &disc_cfg,
                client.clone(),
                format!("{}/disc/auth", server.uri()),
                format!("{}/disc/token", server.uri()),
                format!("{}/disc/users/@me", server.uri()),
            )
            .unwrap(),
        ),
    );
    providers.insert(
        "x".to_string(),
        Arc::new(
            XProvider::with_endpoints(
                &x_cfg,
                client.clone(),
                format!("{}/x/auth", server.uri()),
                format!("{}/x/token", server.uri()),
                format!("{}/x/users/me", server.uri()),
            )
            .unwrap(),
        ),
    );
    providers.insert(
        "facebook".to_string(),
        Arc::new(
            FacebookProvider::with_endpoints(
                &fb_cfg,
                client,
                format!("{}/fb/auth", server.uri()),
                format!("{}/fb/token", server.uri()),
                format!("{}/fb/me", server.uri()),
                format!("{}/fb/debug_token", server.uri()),
            )
            .unwrap(),
        ),
    );

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    for (provider, email) in [
        ("microsoft", ms_email),
        ("discord", disc_email),
        ("x", x_email),
    ] {
        let resp = initiate_and_callback(&app, provider, "auth_code").await;
        assert_eq!(resp.status(), StatusCode::OK, "provider={provider}");
        let uid: Uuid = resp.json()["user_id"]
            .as_str()
            .unwrap()
            .parse()
            .expect("uuid user_id");
        let pw_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(uid)
            .fetch_one(app.pool())
            .await
            .unwrap();
        assert_eq!(pw_hash, "$unusable$oauth$");
        let linked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1 AND provider_id = $2 AND email = $3",
        )
        .bind(uid)
        .bind(provider)
        .bind(email)
        .fetch_one(app.pool())
        .await
        .unwrap();
        assert_eq!(linked, 1, "provider={provider}");
    }

    // Facebook: identity trusted, email never verified. First login
    // provisions an unverified local user with the unusable password hash.
    let resp = initiate_and_callback(&app, "facebook", "auth_code").await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "facebook first login: {}",
        resp.body_str
    );
    let fb_uid: Uuid = resp.json()["user_id"]
        .as_str()
        .unwrap()
        .parse()
        .expect("uuid user_id");
    let (fb_verified, pw_hash): (bool, String) =
        sqlx::query_as("SELECT email_verified, password_hash FROM users WHERE id = $1")
            .bind(fb_uid)
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert!(
        !fb_verified,
        "facebook-provisioned user must start unverified"
    );
    assert_eq!(pw_hash, "$unusable$oauth$");
    let linked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1 AND provider_id = 'facebook' AND email = $2",
    )
    .bind(fb_uid)
    .bind(&fb_email)
    .fetch_one(app.pool())
    .await
    .unwrap();
    assert_eq!(linked, 1);

    // Second login resolves by identity to the same user, singular rows.
    let resp2 = initiate_and_callback(&app, "facebook", "auth_code").await;
    assert_eq!(
        resp2.status(),
        StatusCode::OK,
        "facebook relogin: {}",
        resp2.body_str
    );
    let fb_uid2: Uuid = resp2.json()["user_id"]
        .as_str()
        .unwrap()
        .parse()
        .expect("uuid user_id");
    assert_eq!(fb_uid2, fb_uid);

    let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&fb_email)
        .fetch_one(app.pool())
        .await
        .unwrap();
    assert_eq!(user_count, 1);
    let linked_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE email = $1")
            .bind(&fb_email)
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert_eq!(linked_count, 1);
}

#[tokio::test]
async fn test_x_missing_and_unverified_email_aborts_before_db_touch() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/x/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "x-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    let unverified_email = dynamic_email();
    Mock::given(method("GET"))
        .and(path("/x/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "id": "x-unverified-1",
                "name": "X Unverified",
                "username": "xunv",
                "email": unverified_email
            }
        })))
        .mount(&server)
        .await;

    let x_cfg = ProviderConfig {
        client_id: "x-id".to_string(),
        client_secret: "x-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/x/callback".to_string(),
        enabled: true,
        ..Default::default()
    };
    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert(
        "x".to_string(),
        Arc::new(
            XProvider::with_endpoints(
                &x_cfg,
                reqwest::Client::new(),
                format!("{}/x/auth", server.uri()),
                format!("{}/x/token", server.uri()),
                format!("{}/x/users/me", server.uri()),
            )
            .unwrap(),
        ),
    );

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    let resp = initiate_and_callback(&app, "x", "code1").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::OAuthEmailUnverified));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&unverified_email)
        .fetch_one(app.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn test_oauth_totp_challenge_redemption_and_unusable_password_rejection() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let email = dynamic_email();
    Mock::given(method("POST"))
        .and(path("/disc/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "disc-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/disc/users/@me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": format!("disc-totp-{}", Uuid::new_v4().simple()),
            "username": "disctotp",
            "email": email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let disc_cfg = ProviderConfig {
        client_id: "disc-id".to_string(),
        client_secret: "disc-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/discord/callback".to_string(),
        enabled: true,
        ..Default::default()
    };
    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert(
        "discord".to_string(),
        Arc::new(
            DiscordProvider::with_endpoints(
                &disc_cfg,
                reqwest::Client::new(),
                format!("{}/disc/auth", server.uri()),
                format!("{}/disc/token", server.uri()),
                format!("{}/disc/users/@me", server.uri()),
            )
            .unwrap(),
        ),
    );

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Provision OAuth-only user and verify password login is rejected (dummy Argon2id parity).
    let first = initiate_and_callback(&app, "discord", "c1").await;
    assert_eq!(first.status(), StatusCode::OK);
    let user_id: Uuid = first.json()["user_id"].as_str().unwrap().parse().unwrap();

    let pw_login = app
        .post_json(
            "/auth/login",
            serde_json::json!({ "email": email, "password": "any-password-123" }),
        )
        .await;
    assert_eq!(pw_login.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(pw_login.error_code(), Some(ErrorCode::InvalidCredentials));

    // 2. Enable TOTP for the OAuth-provisioned user.
    let enrollment = app.state.totp_service.enroll_totp(user_id).await.unwrap();
    let code = code_at(
        &enrollment.secret_base32,
        metal_auth::totp::crypto::current_totp_counter(),
    );
    app.state
        .totp_service
        .confirm_enrollment(user_id, &code, "127.0.0.1")
        .await
        .unwrap();

    let sessions_before: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(app.pool())
            .await
            .unwrap();

    // 3. Second OAuth callback must intercept with TwoFactorRequired and mint no session.
    let second = initiate_and_callback(&app, "discord", "c2").await;
    assert_eq!(second.status(), StatusCode::OK);
    let body = second.json();
    assert_eq!(body["two_factor_required"], true);
    let challenge_token = body["challenge_token"].as_str().unwrap().to_string();

    let sessions_after: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert_eq!(sessions_after, sessions_before);

    // 4. Redeem via /auth/totp/verify and confirm a session is minted.
    let verify = app
        .post_json(
            "/auth/totp/verify",
            serde_json::json!({
                "challenge_token": challenge_token,
                "code": next_totp_code(&enrollment.secret_base32),
            }),
        )
        .await;
    assert_eq!(verify.status(), StatusCode::OK);

    let sessions_redeemed: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(app.pool())
            .await
            .unwrap();
    assert_eq!(sessions_redeemed, sessions_before + 1);
}
