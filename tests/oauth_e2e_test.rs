mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use common::*;
use metal_auth::{
    DiscordProvider, ErrorCode, OAuthProvider, OAuthService, ProviderConfig, SessionService,
    XProvider,
};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{header as wm_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Clone)]
struct TestLogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TestLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log mutex").extend_from_slice(buf);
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
            .with_writer(TestLogWriter(Arc::clone(&buf)))
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        Self { buf, _guard: guard }
    }

    fn text(&self) -> String {
        String::from_utf8(self.buf.lock().expect("log mutex").clone()).unwrap_or_default()
    }
}

fn provider_config(id: &str, client_secret: &str) -> ProviderConfig {
    ProviderConfig {
        client_id: format!("{id}-client-id"),
        client_secret: client_secret.to_string(),
        redirect_uri: format!("https://example.com/auth/oauth/{id}/callback"),
        scopes: vec![],
        enabled: true,
        ..Default::default()
    }
}

fn extract_query_param_from_location(headers: &HeaderMap, key: &str) -> String {
    let loc = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header present");
    let url = reqwest::Url::parse(loc).expect("valid Location URL");
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("{key} query parameter present in {loc}"))
}

async fn setup_app_with_providers(providers: HashMap<String, Arc<dyn OAuthProvider>>) -> TestApp {
    let mut app = setup_test_app()
        .await
        .expect("Postgres test app must initialize");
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
        Arc::clone(&session_service),
        Arc::clone(&app.state.totp_service),
        providers,
        app.state.store().shared_state_store(),
    ));
    app.state.config = cfg;
    app.state.session_service = session_service;
    app.state.oauth_service = oauth_service;
    app.router = metal_auth::handler::create_router(app.state.clone()).expect("build router");
    app
}

fn discord_provider(server: &MockServer, client_secret: &str) -> Arc<dyn OAuthProvider> {
    let cfg = provider_config("discord", client_secret);
    Arc::new(
        DiscordProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/oauth2/authorize", server.uri()),
            format!("{}/oauth2/token", server.uri()),
            format!("{}/users/@me", server.uri()),
        )
        .expect("construct DiscordProvider"),
    )
}

fn x_provider(server: &MockServer, client_secret: &str) -> Arc<dyn OAuthProvider> {
    let cfg = provider_config("x", client_secret);
    Arc::new(
        XProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/i/oauth2/authorize", server.uri()),
            format!("{}/2/oauth2/token", server.uri()),
            format!("{}/2/users/me", server.uri()),
        )
        .expect("construct XProvider"),
    )
}

async fn start_oauth_flow_with_challenge(
    app: &TestApp,
    provider: &str,
) -> (String, String, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/auth/oauth/{provider}"))
        .body(Body::empty())
        .expect("build initiate request");
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);

    let state = extract_query_param_from_location(&resp.headers, "state");
    let code_challenge = extract_query_param_from_location(&resp.headers, "code_challenge");
    let cookie_name = &app.state.config.oauth.state_cookie_name;
    let state_cookie = extract_cookie_val(&resp.headers, cookie_name).expect("state cookie set");
    (state, state_cookie, code_challenge)
}

async fn start_oauth_flow(app: &TestApp, provider: &str) -> (String, String) {
    let (state, state_cookie, _) = start_oauth_flow_with_challenge(app, provider).await;
    (state, state_cookie)
}

async fn extract_recorded_code_verifier(server: &MockServer) -> String {
    let recorded = server
        .received_requests()
        .await
        .expect("recorded wiremock requests");
    let token_req = recorded
        .iter()
        .find(|r| r.url.path() == "/oauth2/token")
        .expect("token request recorded");
    let body_str = std::str::from_utf8(&token_req.body).expect("utf8 token form body");
    body_str
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == "code_verifier")
        .map(|(_, v)| v.to_string())
        .expect("code_verifier in token request")
}

fn callback_request(
    app: &TestApp,
    provider: &str,
    code: &str,
    state: &str,
    state_cookie: &str,
    accept_json: bool,
) -> Request<Body> {
    let cookie_name = &app.state.config.oauth.state_cookie_name;
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/auth/oauth/{provider}/callback?code={code}&state={state}"
        ))
        .header(header::COOKIE, format!("{cookie_name}={state_cookie}"));
    if accept_json {
        builder = builder.header(header::ACCEPT, "application/json");
    }
    builder.body(Body::empty()).expect("build callback request")
}

fn assert_state_cookie_cleared(app: &TestApp, headers: &HeaderMap) {
    let cookie_name = &app.state.config.oauth.state_cookie_name;
    let cleared = extract_cookie_header_string(headers, cookie_name)
        .expect("Set-Cookie header clearing state cookie");
    assert!(
        cleared.contains("Max-Age=0"),
        "expected Max-Age=0 in clear-state cookie, got {cleared}"
    );
}

#[tokio::test]
async fn e2e_discord_full_journey_and_session_access() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let email = dynamic_email();
    let discord_id = format!("discord-{}", Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "discord-at-e2e",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "discord-rt-e2e"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(wm_header("authorization", "Bearer discord-at-e2e"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": discord_id,
            "username": "e2edev",
            "email": email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;

    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-ok", &state, &state_cookie, false);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    assert_state_cookie_cleared(&app, &cb_resp.headers);

    let session_cookie =
        extract_cookie_val(&cb_resp.headers, &app.state.config.session.cookie_name)
            .expect("session cookie minted");

    let session_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/session")
        .header(
            header::COOKIE,
            format!("{}={session_cookie}", app.state.config.session.cookie_name),
        )
        .body(Body::empty())
        .expect("build session request");
    let session_resp = app.dispatch(session_req).await;
    assert_eq!(session_resp.status(), StatusCode::OK);
    assert!(session_resp.json()["session_id"].is_string());
    assert_eq!(session_resp.json()["session_type"], json!("cookie"));
}

#[tokio::test]
async fn e2e_totp_two_factor_interception_and_verify() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;

    let ip = dynamic_ip();
    let (email, _pw, secret, _backup, _sess) = enabled_user(&app, &ip).await;
    let discord_id = format!("discord-2fa-{}", Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "discord-at-2fa",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(wm_header("authorization", "Bearer discord-at-2fa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": discord_id,
            "username": "twofauser",
            "email": email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-2fa", &state, &state_cookie, true);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::OK);
    assert!(
        extract_cookie_val(&cb_resp.headers, &app.state.config.session.cookie_name).is_none(),
        "session cookie must not be issued before TOTP verification"
    );
    assert_eq!(cb_resp.json()["two_factor_required"], json!(true));
    let challenge_token = cb_resp.json()["challenge_token"]
        .as_str()
        .expect("challenge_token present")
        .to_string();

    let verify_resp = app
        .post_json(
            "/auth/totp/verify",
            json!({
                "challenge_token": challenge_token,
                "code": next_totp_code(&secret),
            }),
        )
        .await;
    assert_eq!(verify_resp.status(), StatusCode::OK);
    assert!(
        extract_cookie_val(&verify_resp.headers, &app.state.config.session.cookie_name).is_some(),
        "session cookie must be minted after TOTP verification"
    );
}

#[tokio::test]
async fn e2e_pre_hijacking_unverified_local_user_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;

    let email = dynamic_email();
    let local_user = app
        .state
        .store
        .users()
        .create_user(&email, "$argon2id$v=19$m=16,t=2,p=1$placeholder$hash")
        .await
        .expect("create unverified local user");
    assert!(!local_user.email_verified);

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "discord-at-hijack",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(wm_header("authorization", "Bearer discord-at-hijack"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("discord-hijack-{}", Uuid::new_v4()),
            "username": "hijacker",
            "email": email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-hijack", &state, &state_cookie, true);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        cb_resp.error_code(),
        Some(ErrorCode::OAuthAccountLinkConflict)
    );
    assert!(
        app.state
            .store
            .oauth()
            .list_accounts_for_user(local_user.id)
            .await
            .expect("list oauth accounts")
            .is_empty()
    );
}

#[tokio::test]
async fn e2e_unverified_oauth_email_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "discord-at-unverified",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(wm_header("authorization", "Bearer discord-at-unverified"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("discord-unver-{}", Uuid::new_v4()),
            "username": "unverified",
            "email": email,
            "verified": false
        })))
        .mount(&server)
        .await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;

    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-unver", &state, &state_cookie, true);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(cb_resp.error_code(), Some(ErrorCode::OAuthEmailUnverified));
    assert_eq!(count_users_by_email(app.pool(), &email).await.unwrap(), 0);
}

#[tokio::test]
async fn e2e_x_missing_email_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/2/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "x-at-noemail",
            "token_type": "bearer",
            "expires_in": 7200
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2/users/me"))
        .and(wm_header("authorization", "Bearer x-at-noemail"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "id": format!("x-user-{}", Uuid::new_v4()),
                "name": "No Email User",
                "username": "noemail"
            }
        })))
        .mount(&server)
        .await;

    let mut providers = HashMap::new();
    providers.insert("x".to_string(), x_provider(&server, "x-secret"));
    let app = setup_app_with_providers(providers).await;
    let users_before = count_users(app.pool()).await.unwrap();

    let (state, state_cookie) = start_oauth_flow(&app, "x").await;
    let cb_req = callback_request(&app, "x", "code-x-noemail", &state, &state_cookie, true);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(cb_resp.error_code(), Some(ErrorCode::OAuthEmailRequired));
    assert_eq!(count_users(app.pool()).await.unwrap(), users_before);
}

#[tokio::test]
async fn e2e_state_tampering_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;

    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;

    let bad_query = callback_request(
        &app,
        "discord",
        "code-any",
        &format!("{state}-tampered"),
        &state_cookie,
        true,
    );
    let query_resp = app.dispatch(bad_query).await;
    assert_eq!(query_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(query_resp.error_code(), Some(ErrorCode::OAuthStateInvalid));

    let bad_cookie = callback_request(
        &app,
        "discord",
        "code-any",
        &state,
        &format!("{state_cookie}tampered"),
        true,
    );
    let cookie_resp = app.dispatch(bad_cookie).await;
    assert_eq!(cookie_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(cookie_resp.error_code(), Some(ErrorCode::OAuthStateInvalid));
}

#[tokio::test]
async fn e2e_pkce_verifier_mismatch_rejected() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "PKCE code_verifier mismatch"
        })))
        .mount(&server)
        .await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, "discord-secret"),
    );
    let app = setup_app_with_providers(providers).await;
    let users_before = count_users(app.pool()).await.unwrap();

    let (state, state_cookie, code_challenge) =
        start_oauth_flow_with_challenge(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-pkce", &state, &state_cookie, true);
    let cb_resp = app.dispatch(cb_req).await;

    assert_eq!(cb_resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(cb_resp.error_code(), Some(ErrorCode::OAuthProviderError));

    let code_verifier = extract_recorded_code_verifier(&server).await;
    assert_eq!(
        metal_auth::compute_challenge(&code_verifier),
        code_challenge,
        "token request code_verifier must hash to authorize code_challenge"
    );
    assert!(
        extract_cookie_val(&cb_resp.headers, &app.state.config.session.cookie_name).is_none(),
        "session cookie must not be issued on PKCE failure"
    );
    assert_eq!(count_users(app.pool()).await.unwrap(), users_before);
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_zero_leak_telemetry_capture() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let email = dynamic_email();

    let client_secret = "sentinel-client-secret-9981";
    let access_token = "sentinel-access-token-7742";
    let refresh_token = "sentinel-refresh-token-5531";
    let id_token = "sentinel-id-token-3319";

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh_token,
            "id_token": id_token
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(wm_header(
            "authorization",
            format!("Bearer {access_token}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("discord-tel-{}", Uuid::new_v4()),
            "username": "telemetrydev",
            "email": email,
            "verified": true
        })))
        .mount(&server)
        .await;

    let mut providers = HashMap::new();
    providers.insert(
        "discord".to_string(),
        discord_provider(&server, client_secret),
    );
    let app = setup_app_with_providers(providers).await;

    let log_scope = TestLogScope::new();
    let (state, state_cookie) = start_oauth_flow(&app, "discord").await;
    let cb_req = callback_request(&app, "discord", "code-tel", &state, &state_cookie, false);
    let cb_resp = app.dispatch(cb_req).await;
    assert_eq!(cb_resp.status(), StatusCode::FOUND);

    let code_verifier = extract_recorded_code_verifier(&server).await;

    let logs = log_scope.text();
    assert!(!logs.is_empty(), "expected tracing logs to be captured");
    for (label, secret) in [
        ("client_secret", client_secret),
        ("access_token", access_token),
        ("refresh_token", refresh_token),
        ("id_token", id_token),
        ("code_verifier", code_verifier.as_str()),
    ] {
        assert!(
            !logs.contains(secret),
            "captured tracing logs leaked sensitive field `{label}`"
        );
    }
}
