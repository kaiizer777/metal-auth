mod common;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::Utc;
use common::*;
use jsonwebtoken::{Algorithm, Header, encode};
use metal_auth::{
    AppleProvider, GitHubProvider, GoogleProvider, OAuthAccount, OAuthProvider, OAuthService,
    ProviderConfig, RateLimiter, SessionService, User,
};
use serde::Serialize;
use uuid::Uuid;
use wiremock::matchers::{header as wm_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_EC_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg80bQVIVk8j478T1G\nbpAeMo50IbEghq+GGg0l0/0rPlahRANCAAQH8ORbGJ8Lv2FAtRIwd1UhQcFxjSut\nhcBWj2+0aSbPnGktPO19SuWvGeqDUtSF95/eUScRQ9Ww6XHj+fWMn8R+\n-----END PRIVATE KEY-----";

const TEST_RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC9JztAtKCKHeqw\nO/NFph+PsTY+DkJrhrvgcnbt9NleRcJ1qPNi6ADQ8y8QCEZPz+GBrKJ57dCJRhqW\nIA8rA9dbm7vlH5wRVOj5M9p3Wt7dGZmDxSPxZ35yzgMhH+Q13j245NW5CbnVRgr8\nxMt3Sdc6ObmcioBAnzzLCA0h2VWJIbbgWdzQb+IWqt+rNjzDlMNCwIowHfsNyLK5\nKPCw4XUCKXKKzsly9XGJp/L1dNVjzSROdu8RZXn/swiAgEZ3hXi564dJcrj+FXsx\nehXGhNnUYKw6QNMKG5bzb0rZuIAEVS4hpkuc6yVVYXBzD6q2HXSjn+FibXRx2wPI\nGbDUTVKJAgMBAAECggEAGNJFHECXsIgse+PiEIm0Ko7+pzYH0URk8xcSNDelLpHI\n6te42InJUaIX0urDD0YgOXwF9ioW62yfoIOkeeiPIh5VkcOMH1odGFaNnIv4Ittx\nIbGE/fCuzzHphzdAIzF+t/yPbzCviiUe2/yXFphB/goFKV2jZtd+isYLsx1p9AyW\nwSXlWpRC0ont8exXVy57QwKamIUJ9Avqkg/OM+BDCJm+YjH/aDXDJ3MbWkQ1HjNx\n7JeZzPO9ILoRoGeZ3KtsNV9DOtpHmKqxOqPcGkphRcL+KXtRXkDfJGj3haRtJXEA\nlJb0kzFfUimSSyja2fxLWg7TwKz+HlB/YfOXkaf8YQKBgQDj2jiGJyD7nnf2/TZ2\nR1BnkjwwYkQrG/HJ0KlGg8jfxS8UahHHeZqSMOU0Bb4Z5jP7TNwyqNMTC2zx35vP\nXZQyyBcZM/yVbQX+/3BsxIv6q2klz/+HiI88hT9nHOURKXdcSA3yYu5y9ZQU96Ib\nwJRe8bxu12S/7dxAQYMht4XiSwKBgQDUhSiG/VLJsLwQGJ4ZurlzOI7mc5tYmr5s\nLurR1fuP+TREDa0BMaPhkq4us7c6G/G+jomjRK+hpEhmVOOu799i+VjRUza4jeWE\nIitGeRZLgmFhXsfCSniqSb+b3GGE8kJfnVwQh66DHgyR4BE4MRiGJVI/W58+xrcm\n/sKR0Fl5+wKBgB8E5FEPHqRirH5JdpKfnsia1erYVeNwiHgrGgBpjH06QPCMiCMZ\n4PsqAOoWJg0sk8MQcaHL7gBXu9spz/JpEPXg25QoyagmEXznlYyZLV1Q3J2zNVxk\nMOvSUBFfk6fEd2VuwcdPxJqN6Dz6gW05yHkse7SzShn+7c8pnAqJC4cFAoGAFqxe\nNoiwXHROnCkENRqGzpQqKswKttlLl58pzllWDXY47UnIO2hgY6CSlMj3s2tnzzzF\n0nVxh31PfBtybyeIXbbckvidzfLVmdNLaqlgh43RdeH2zfPEC+byWl6YyOZPzoOr\nXtga9kIudSHCtIwIYcd5jujnhHsO70oe2A+yfCECgYBSZcbi2qrjyHTahqqWQkx1\nZPvNNEfsMUT+61vwCTCKvtYoFurP1qHMwwGNQU1jb0z66beBq2JzsMs25EopkAJ4\nzzllk6vQJkvzYkPDb9ntLDK7fpM3MeuDlq79VsJKpPhK/GxUDZiXRKnVOx13RXG5\nqaFHQWXrR+Tne43oPjXUXw==\n-----END PRIVATE KEY-----";

const TEST_RSA_N: &str = "vSc7QLSgih3qsDvzRaYfj7E2Pg5Ca4a74HJ27fTZXkXCdajzYugA0PMvEAhGT8_hgayiee3QiUYaliAPKwPXW5u75R-cEVTo-TPad1re3RmZg8Uj8Wd-cs4DIR_kNd49uOTVuQm51UYK_MTLd0nXOjm5nIqAQJ88ywgNIdlViSG24Fnc0G_iFqrfqzY8w5TDQsCKMB37DciyuSjwsOF1Ailyis7JcvVxiafy9XTVY80kTnbvEWV5_7MIgIBGd4V4ueuHSXK4_hV7MXoVxoTZ1GCsOkDTChuW829K2biABFUuIaZLnOslVWFwcw-qth10o5_hYm10cdsDyBmw1E1SiQ";
const TEST_RSA_E: &str = "AQAB";

#[derive(Debug, Serialize)]
struct MockAppleClaims {
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<serde_json::Value>,
}

fn mint_test_apple_id_token(kid: &str, claims: MockAppleClaims) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
    encode(&header, &claims, &encoding_key).unwrap()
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
async fn test_oauth_google_end_to_end_flow() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();
    let test_sub = format!("google-user-{}", uuid::Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-at-test",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .and(wm_header("Authorization", "Bearer goog-at-test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": &test_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Test Google User"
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

    // 1. Initiate flow: GET /auth/oauth/google?redirect_url=/dashboard
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google?redirect_url=/dashboard")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);

    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state")
        .expect("oauth_state cookie set on initiate");

    // 2. Callback flow: GET /auth/oauth/google/callback (Browser flow -> 302 redirect)
    let callback_uri = format!("/auth/oauth/google/callback?code=good_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.header(header::LOCATION.as_str()), Some("/dashboard"));

    // Verify session cookie set and oauth_state cookie cleared
    let session_cookie_name = &app.state.config.session.cookie_name;
    let session_cookie = extract_cookie_value(&resp.headers, session_cookie_name)
        .expect("session cookie set on callback");
    let cleared_state_cookie = extract_cookie_value(&resp.headers, "oauth_state")
        .expect("oauth_state cleared on callback");
    assert_eq!(cleared_state_cookie, "");

    // 3. Verify user and oauth_accounts row created in DB
    let user_row: User = sqlx::query_as::<_, User>(
        "SELECT id, email, password_hash, email_verified, created_at, updated_at FROM users WHERE email = $1",
    )
    .bind(&test_email)
    .fetch_one(app.pool())
    .await
    .expect("user provisioned in users table");
    assert!(user_row.email_verified);
    assert!(
        user_row.password_hash.starts_with("$unusable$oauth$") || user_row.password_hash.is_empty()
    );

    let oauth_row: OAuthAccount = sqlx::query_as::<_, OAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, email, created_at, updated_at FROM oauth_accounts WHERE user_id = $1",
    )
    .bind(user_row.id)
    .fetch_one(app.pool())
    .await
    .expect("oauth link row created");
    assert_eq!(oauth_row.provider_id, "google");
    assert_eq!(oauth_row.provider_user_id, test_sub);

    // 4. Authenticated request: GET /auth/oauth/accounts
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let accounts: Vec<serde_json::Value> =
        serde_json::from_str(&resp.body_str).expect("accounts list json");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["provider_id"], "google");
    assert_eq!(accounts[0]["provider_user_id"], test_sub);
}

const TOTP_GOOGLE_ACCESS_TOKEN: &str = "goog-2fa-at";

/// Google-provider app whose callback resolves `email`, with that account TOTP-enabled.
async fn setup_totp_oauth_app(server: &MockServer, email: &str) -> Option<(TestApp, Uuid, String)> {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": TOTP_GOOGLE_ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": format!("google-2fa-{}", Uuid::new_v4().simple()),
            "email": email,
            "email_verified": true,
            "name": "Two Factor Google User"
        })))
        .mount(server)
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

    let app = setup_oauth_test_app(providers).await?;

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, TRUE)",
    )
    .bind(user_id)
    .bind(email)
    .bind("$unusable$oauth$test")
    .execute(app.pool())
    .await
    .expect("insert TOTP-enabled local user");

    let enrollment = app
        .state
        .totp_service
        .enroll_totp(user_id)
        .await
        .expect("enroll");
    let code = code_at(
        &enrollment.secret_base32,
        metal_auth::totp::crypto::current_totp_counter(),
    );
    app.state
        .totp_service
        .confirm_enrollment(user_id, &code, "127.0.0.1")
        .await
        .expect("confirm");

    Some((app, user_id, enrollment.secret_base32))
}

/// Starts the flow and returns the signed state token plus the `oauth_state` cookie.
async fn initiate_google(app: &TestApp, redirect_url: Option<&str>) -> (String, String) {
    let uri = match redirect_url {
        Some(url) => format!("/auth/oauth/google?redirect_url={url}"),
        None => "/auth/oauth/google".to_string(),
    };
    let req = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(
        resp.status(),
        StatusCode::FOUND,
        "initiate must redirect to the provider"
    );

    (
        extract_state_from_location(&resp.headers),
        extract_cookie_value(&resp.headers, "oauth_state").expect("oauth_state cookie set"),
    )
}

#[tokio::test]
async fn oauth_callback_refuses_to_replace_a_different_users_session() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let attacker_email = dynamic_email();
    let attacker_sub = format!("google-attacker-{}", Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "attacker-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": attacker_sub,
            "email": attacker_email,
            "email_verified": true,
            "name": "Attacker"
        })))
        .mount(&server)
        .await;

    let cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "http://localhost:3000/auth/oauth/google/callback".to_string(),
        scopes: vec!["openid".to_string(), "email".to_string()],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let google = GoogleProvider::with_endpoints(
        &cfg,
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

    let victim_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, $4)",
    )
    .bind(victim_id)
    .bind(dynamic_email())
    .bind("argon2id$victim")
    .bind(true)
    .execute(app.pool())
    .await
    .unwrap();

    let session_service = SessionService::new(
        Arc::clone(&app.state.store),
        Arc::new(app.state.config.clone()),
    );
    let (_victim_session, victim_token) = session_service
        .create_session(victim_id, "cookie", None, None)
        .await
        .unwrap();
    let cookie_name = &app.state.config.session.cookie_name;

    // Attacker starts a login flow, then forces the callback onto the victim's browser.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    let callback_uri =
        format!("/auth/oauth/google/callback?code=attacker_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(
            header::COOKIE,
            format!("{cookie_name}={victim_token}; oauth_state={state_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        extract_cookie_value(&resp.headers, cookie_name).is_none(),
        "no session cookie may be issued over the victim's session"
    );
    assert!(
        extract_cookie_value(&resp.headers, "csrf_token").is_none(),
        "no CSRF cookie may be issued over the victim's session"
    );
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some(String::new()),
        "the rejected state must be cleared"
    );

    // The victim's session row survives and still resolves.
    assert_eq!(count_sessions_for_user(app.pool(), victim_id).await, 1);
    assert!(session_service.get_session(&victim_token).await.is_ok());

    // No usable session is left behind for the attacker's identity.
    let attacker_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&attacker_email)
        .fetch_optional(app.pool())
        .await
        .unwrap();
    if let Some(attacker_id) = attacker_id {
        assert_eq!(count_sessions_for_user(app.pool(), attacker_id).await, 0);
    }

    // A cookie-less browser still completes the normal login flow.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    let callback_uri =
        format!("/auth/oauth/google/callback?code=attacker_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(extract_cookie_value(&resp.headers, cookie_name).is_some());
}

#[tokio::test]
async fn oauth_callback_2fa_browser_gets_a_redirect_and_an_httponly_cookie() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let test_email = dynamic_email();

    let Some((app, user_id, _secret)) = setup_totp_oauth_app(&server, &test_email).await else {
        return;
    };

    let (state_token, state_cookie) = initiate_google(&app, Some("/app/settings")).await;
    let callback_uri = format!("/auth/oauth/google/callback?code=good_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    assert_eq!(
        resp.status(),
        StatusCode::FOUND,
        "a browser client must be redirected back into the flow"
    );
    let location = resp
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location header");
    assert_eq!(location, "/app/settings", "the destination is kept");

    let challenge_cookie =
        extract_cookie_header_string(&resp.headers, "totp_challenge").expect("challenge cookie");
    assert!(
        challenge_cookie.contains("HttpOnly"),
        "the challenge cookie must be script-unreadable: {challenge_cookie}"
    );
    let challenge =
        extract_cookie_value(&resp.headers, "totp_challenge").expect("challenge cookie value");
    assert_eq!(challenge.len(), 64);
    assert!(challenge.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        !location.contains(&challenge),
        "the challenge must never travel in a URL"
    );

    assert!(
        extract_cookie_value(&resp.headers, &app.state.config.session.cookie_name).is_none(),
        "a pending challenge must not issue a session"
    );
    assert!(
        extract_cookie_value(&resp.headers, "csrf_token").is_none(),
        "a pending challenge must not issue a CSRF cookie"
    );
    assert_eq!(
        extract_cookie_value(&resp.headers, "oauth_state"),
        Some(String::new()),
        "the state cookie is single-use and must be cleared"
    );

    assert_eq!(
        app.state
            .totp_service
            .validate_two_factor_token(&challenge)
            .await
            .expect("delivered challenge is redeemable"),
        user_id
    );
    assert_eq!(
        count_sessions_for_user(app.pool(), user_id).await,
        0,
        "no session may exist before the second factor is verified"
    );
}

#[tokio::test]
async fn oauth_callback_2fa_non_browser_response_is_unchanged() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let test_email = dynamic_email();

    let Some((app, user_id, _secret)) = setup_totp_oauth_app(&server, &test_email).await else {
        return;
    };

    for extra_header in [
        Some(("x-auth-type", "bearer")),
        Some(("accept", "application/json")),
    ] {
        let (state_token, state_cookie) = initiate_google(&app, Some("/app/settings")).await;
        let callback_uri =
            format!("/auth/oauth/google/callback?code=good_code&state={state_token}");
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&callback_uri)
            .header(header::COOKIE, format!("oauth_state={state_cookie}"));
        if let Some((name, value)) = extra_header {
            builder = builder.header(name, value);
        }
        let resp = app.dispatch(builder.body(Body::empty()).unwrap()).await;

        assert_eq!(resp.status(), StatusCode::OK, "{extra_header:?}");
        assert_eq!(
            resp.header(header::CONTENT_TYPE.as_str()),
            Some("application/json"),
            "{extra_header:?}"
        );
        assert!(
            resp.header(header::LOCATION.as_str()).is_none(),
            "non-browser callers must not be redirected: {extra_header:?}"
        );

        let challenge = resp.json()["challenge_token"]
            .as_str()
            .expect("challenge token in body")
            .to_string();
        assert_eq!(resp.json()["two_factor_required"], serde_json::json!(true));
        assert_eq!(
            resp.body_str,
            format!(r#"{{"two_factor_required":true,"challenge_token":"{challenge}"}}"#),
            "the JSON body must stay byte-identical: {extra_header:?}"
        );
        assert_eq!(
            extract_cookie_value(&resp.headers, "oauth_state"),
            Some(String::new()),
            "the state cookie is cleared on every path: {extra_header:?}"
        );
        assert!(
            extract_cookie_value(&resp.headers, "totp_challenge").is_none(),
            "API clients keep the body handoff, not a challenge cookie: {extra_header:?}"
        );
    }

    assert_eq!(
        count_sessions_for_user(app.pool(), user_id).await,
        0,
        "no session may exist before the second factor is verified"
    );
}

#[tokio::test]
async fn test_oauth_bearer_flow_transport() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-bearer-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "google-bearer-002",
            "email": test_email,
            "email_verified": true,
            "name": "Bearer Google User"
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

    // Callback with X-Auth-Type: bearer
    let callback_uri = format!("/auth/oauth/google/callback?code=bearer_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header("x-auth-type", "bearer")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify raw token returned in response body and no session cookie set
    let json = resp.json();
    let raw_token = json["token"].as_str().expect("raw token in body");
    assert!(!raw_token.is_empty());
    assert!(extract_cookie_value(&resp.headers, &app.state.config.session.cookie_name).is_none());

    // Verify session works via Authorization: Bearer <token>
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/session")
        .header(header::AUTHORIZATION, format!("Bearer {raw_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json()["session_type"], "bearer");
}

#[tokio::test]
async fn test_oauth_auto_links_verified_existing_local_user() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();
    let test_sub = format!("google-existing-user-{}", uuid::Uuid::new_v4());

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

    // Pre-create verified local user
    let existing_user_id = uuid::Uuid::new_v4();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(existing_user_id)
    .bind(&test_email)
    .bind("some_hash")
    .bind(true)
    .bind(now)
    .bind(now)
    .execute(app.pool())
    .await
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-link-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": &test_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Existing User"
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
    let callback_uri = format!("/auth/oauth/google/callback?code=link_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Assert existing user ID was linked, not duplicated
    assert_eq!(
        resp.json()["user_id"].as_str().unwrap(),
        existing_user_id.to_string()
    );

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&test_email)
        .fetch_one(app.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);

    let link: OAuthAccount = sqlx::query_as::<_, OAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, email, created_at, updated_at FROM oauth_accounts WHERE user_id = $1"
    )
    .bind(existing_user_id)
    .fetch_one(app.pool())
    .await
    .unwrap();
    assert_eq!(link.provider_id, "google");
    assert_eq!(link.provider_user_id, test_sub);
}

#[tokio::test]
async fn test_oauth_multi_provider_link_and_unlink_lifecycle() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();
    let google_sub = format!("google-multi-{}", uuid::Uuid::new_v4());
    let github_id: u64 =
        Utc::now().timestamp_nanos_opt().unwrap_or(0).unsigned_abs() % 900_000_000 + 100_000_000;

    // Google mocks
    Mock::given(method("POST"))
        .and(path("/google/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "google-at-multi",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/google/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": &google_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Multi User"
        })))
        .mount(&server)
        .await;

    // GitHub mocks
    Mock::given(method("POST"))
        .and(path("/github/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "github-at-multi",
            "token_type": "Bearer",
            "scope": "read:user,user:email"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/github/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": github_id,
            "login": "multiverse",
            "email": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/github/user/emails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "email": test_email,
                "primary": true,
                "verified": true
            }
        ])))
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
        format!("{}/google/auth", server.uri()),
        format!("{}/google/token", server.uri()),
        format!("{}/google/userinfo", server.uri()),
    )
    .unwrap();

    let github_cfg = ProviderConfig {
        client_id: "github-id".to_string(),
        client_secret: "github-secret".to_string(),
        redirect_uri: "https://example.com/auth/oauth/github/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };
    let github = GitHubProvider::with_endpoints(
        &github_cfg,
        reqwest::Client::new(),
        format!("{}/github/auth", server.uri()),
        format!("{}/github/token", server.uri()),
        format!("{}/github/user", server.uri()),
        format!("{}/github/user/emails", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));
    providers.insert("github".to_string(), Arc::new(github));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // 1. Log in with Google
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

    let session_cookie_name = &app.state.config.session.cookie_name;
    let session_cookie = extract_cookie_value(&resp.headers, session_cookie_name).unwrap();
    let csrf_cookie = extract_cookie_value(&resp.headers, "csrf_token").unwrap();

    // Unlink now demands a fresh proof, and an OAuth-provisioned user has an unusable
    // password: seed a usable one so the password branch can be exercised.
    let unlink_password = dynamic_password();
    let password_hash = metal_auth::crypto::hash_password(&unlink_password, &app.state.config.auth)
        .expect("hash the seeded password");
    sqlx::query("UPDATE users SET password_hash = $1 WHERE email = $2")
        .bind(&password_hash)
        .bind(&test_email)
        .execute(app.pool())
        .await
        .expect("seed a usable password");

    // 2. Initiate GitHub flow to get valid state cookie and token for linking
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/github")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let gh_state_token = extract_state_from_location(&resp.headers);
    let gh_state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 3. Link GitHub account via POST /auth/oauth/github/link (requires session + CSRF)
    let link_body = serde_json::json!({
        "code": "gh_code_valid",
        "state": gh_state_token,
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/github/link")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", &csrf_cookie)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}; oauth_state={gh_state_cookie}"),
        )
        .body(Body::from(serde_json::to_vec(&link_body).unwrap()))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json()["provider_id"], "github");
    let state_cleared = resp.headers.get_all(header::SET_COOKIE).iter().any(|v| {
        let s = v.to_str().unwrap_or("");
        s.contains("oauth_state=") && s.contains("Max-Age=0")
    });
    assert!(
        state_cleared,
        "oauth_state cookie must be cleared upon linking"
    );

    // 4. Verify list accounts returns both Google and GitHub
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert_eq!(accounts.len(), 2);

    // 5. Unlink without the CSRF token is rejected and leaves the link intact
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/github/unlink")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.json()["code"], "CSRF_TOKEN_MISSING");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert_eq!(
        accounts.len(),
        2,
        "rejected unlink must not remove the link"
    );

    // 6. Unlink GitHub account via POST /auth/oauth/github/unlink with a fresh proof
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/github/unlink")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", &csrf_cookie)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}"),
        )
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "password": unlink_password })).unwrap(),
        ))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json()["message"], "account unlinked");

    // 7. Verify list accounts now returns 1 account (Google)
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["provider_id"], "google");

    // 8. A wrong proof is rejected and leaves the remaining link intact
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/unlink")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", &csrf_cookie)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}"),
        )
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "password": dynamic_password() })).unwrap(),
        ))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.json()["code"], "INVALID_CREDENTIALS");

    // Assert Google account is still linked
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert_eq!(accounts.len(), 1);

    // 9. The seeded password is itself a remaining method, so the last provider unlinks
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/unlink")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", &csrf_cookie)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}; csrf_token={csrf_cookie}"),
        )
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "password": unlink_password })).unwrap(),
        ))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json()["message"], "account unlinked");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert!(accounts.is_empty(), "both links are gone");
}

/// Seeds a local user with a usable password, one Google link, and a cookie session.
async fn unlink_fixture(app: &TestApp) -> (Uuid, String, Session) {
    let password = dynamic_password();
    let password_hash = metal_auth::crypto::hash_password(&password, &app.state.config.auth)
        .expect("hash the fixture password");
    let user_id = Uuid::new_v4();
    let email = dynamic_email();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, TRUE)",
    )
    .bind(user_id)
    .bind(&email)
    .bind(&password_hash)
    .execute(app.pool())
    .await
    .expect("insert fixture user");
    sqlx::query(
        "INSERT INTO oauth_accounts (user_id, provider_id, provider_user_id, email) \
         VALUES ($1, 'google', $2, $3)",
    )
    .bind(user_id)
    .bind(format!("google-unlink-{}", Uuid::new_v4()))
    .bind(&email)
    .execute(app.pool())
    .await
    .expect("link the fixture identity");

    let (session_row, raw) = app
        .state
        .session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("create fixture session");
    let session = Session {
        sid: raw,
        csrf: session_row
            .csrf_token
            .expect("cookie session carries a csrf token"),
    };
    (user_id, password, session)
}

async fn count_oauth_links(app: &TestApp, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(app.pool())
        .await
        .expect("oauth link count")
}

#[tokio::test]
async fn test_oauth_unlink_requires_a_fresh_proof() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, password, session) = unlink_fixture(&app).await;

    for body in [
        serde_json::json!({}),
        serde_json::json!({ "password": "" }),
        serde_json::json!({ "password": password, "totp_code": "000000" }),
    ] {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/oauth/google/unlink",
                body,
                &session,
                &dynamic_ip(),
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["code"], "VALIDATION_ERROR");
    }

    // A body-less request is a JSON extractor rejection, not a successful unlink.
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert("x-csrf-token", session.csrf.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!(
            "{}={}; csrf_token={}",
            app.state.config.session.cookie_name, session.sid, session.csrf
        )
        .parse()
        .unwrap(),
    );
    let req = empty_request_with_headers(Method::POST, "/auth/oauth/google/unlink", headers);
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    assert_eq!(
        count_oauth_links(&app, user_id).await,
        1,
        "a rejected proof must not remove the link"
    );
}

#[tokio::test]
async fn test_oauth_unlink_rejects_a_wrong_password() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, _password, session) = unlink_fixture(&app).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "password": dynamic_password() }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.json()["code"], "INVALID_CREDENTIALS");
    assert_eq!(count_oauth_links(&app, user_id).await, 1);
}

#[tokio::test]
async fn test_oauth_unlink_with_a_fresh_proof_removes_the_link() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, password, session) = unlink_fixture(&app).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert_eq!(resp.json()["message"], "account unlinked");
    assert_eq!(count_oauth_links(&app, user_id).await, 0);
}

#[tokio::test]
async fn test_oauth_unlink_rejects_a_password_superseded_while_the_proof_ran() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, password, session) = unlink_fixture(&app).await;

    // Stage a password reset that holds the users row lock: the proof verifies against the
    // old committed hash, then the handler must wait here and reject the superseded one.
    let mut reset = app.pool().begin().await.expect("begin the staged reset");
    let _: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut *reset)
        .await
        .expect("lock the user row");
    // The reset connection holds the row lock, so its pid is the blocker the unlink
    // request must wait on.
    let reset_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *reset)
        .await
        .expect("reset backend pid readable");
    let new_hash = metal_auth::crypto::hash_password(&dynamic_password(), &app.state.config.auth)
        .expect("hash the replacement password");
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&new_hash)
        .bind(user_id)
        .execute(&mut *reset)
        .await
        .expect("stage the replacement hash");

    let unlink = app.dispatch(session_request(
        &app,
        Method::POST,
        "/auth/oauth/google/unlink",
        serde_json::json!({ "password": password }),
        &session,
        &dynamic_ip(),
    ));
    let commit_reset = async {
        // Release the row only once the unlink request is queued behind it, so the handler
        // cannot slip between the proof and the mutation. Fail if the waiter never appears
        // instead of committing and passing by accident.
        //
        // The waiter is identified by its lock footprint, not by pg_stat_activity.query:
        // while the locked credential read waits for the reset transaction it holds a tuple
        // lock on users and waits on that transaction's xid, but Postgres does not expose the
        // in-flight statement text for it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_locks blocked \
                 JOIN pg_stat_activity activity ON activity.pid = blocked.pid \
                 WHERE NOT blocked.granted AND blocked.locktype = 'transactionid' \
                 AND activity.wait_event_type = 'Lock' \
                 AND $1 = ANY (pg_blocking_pids(blocked.pid)) \
                 AND EXISTS ( \
                     SELECT 1 FROM pg_locks held \
                     WHERE held.pid = blocked.pid AND held.granted \
                     AND held.locktype = 'tuple' AND held.relation = 'users'::regclass \
                 )",
            )
            .bind(reset_pid)
            .fetch_one(&mut *reset)
            .await
            .expect("inspect lock waits");
            if waiting > 0 {
                break;
            }
            if std::time::Instant::now() > deadline {
                panic!("unlink never waited on the user-row lock before the proof recheck");
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        reset.commit().await.expect("commit the staged reset");
    };

    let (resp, ()) = tokio::join!(unlink, commit_reset);

    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "body: {}",
        resp.body_str
    );
    assert_eq!(resp.json()["code"], "INVALID_CREDENTIALS");
    assert_eq!(
        count_oauth_links(&app, user_id).await,
        1,
        "a superseded proof must not unlink"
    );
}

#[tokio::test]
async fn test_oauth_unlink_is_rate_limited_by_the_totp_budgets() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, password, session) = unlink_fixture(&app).await;

    let totp = &app.state.config.totp;
    for _ in 0..totp.rate_limit_user_max_attempts {
        app.state
            .rate_limiter
            .check_totp_user_limit(user_id, totp)
            .await
            .expect("the budget admits its configured attempts");
    }

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.json()["code"], "TOTP_RATE_LIMIT_EXCEEDED");
    assert!(
        resp.header("retry-after").is_some(),
        "a 429 must advertise Retry-After"
    );
    assert_eq!(count_oauth_links(&app, user_id).await, 1);
}

#[tokio::test]
async fn test_oauth_unlink_is_rate_limited_by_the_ip_budget() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_oauth_test_app(HashMap::new()).await else {
        return;
    };
    let (user_id, password, session) = unlink_fixture(&app).await;

    let ip = dynamic_ip();
    let totp = &app.state.config.totp;
    for _ in 0..totp.rate_limit_ip_max_attempts {
        app.state
            .rate_limiter
            .check_totp_ip_limit(&ip, totp)
            .await
            .expect("the IP budget admits its configured attempts");
    }

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "password": password }),
            &session,
            &ip,
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.json()["code"], "TOTP_RATE_LIMIT_EXCEEDED");
    assert!(
        resp.header("retry-after").is_some(),
        "a 429 must advertise Retry-After"
    );
    assert_eq!(count_oauth_links(&app, user_id).await, 1);
}

#[tokio::test]
async fn test_oauth_unlink_by_totp_code_burns_the_code() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let test_email = dynamic_email();

    let Some((app, user_id, secret)) = setup_totp_oauth_app(&server, &test_email).await else {
        return;
    };

    // A usable password keeps the last-factor guard satisfied once the provider is gone.
    let password = dynamic_password();
    let password_hash = metal_auth::crypto::hash_password(&password, &app.state.config.auth)
        .expect("hash the fixture password");
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&password_hash)
        .bind(user_id)
        .execute(app.pool())
        .await
        .expect("seed a usable password");
    sqlx::query(
        "INSERT INTO oauth_accounts (user_id, provider_id, provider_user_id, email) \
         VALUES ($1, 'google', $2, $3)",
    )
    .bind(user_id)
    .bind(format!("google-totp-unlink-{}", Uuid::new_v4()))
    .bind(&test_email)
    .execute(app.pool())
    .await
    .expect("link a google identity");

    let (session_row, raw) = app
        .state
        .session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("create a cookie session");
    let session = Session {
        sid: raw,
        csrf: session_row.csrf_token.expect("csrf token"),
    };

    let code = next_totp_code(&secret);
    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "totp_code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert_eq!(count_oauth_links(&app, user_id).await, 0);

    // The code is single-use: a replay cannot remove anything else.
    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "totp_code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.json()["code"], "TOTP_CODE_REPLAYED");
}

#[tokio::test]
async fn test_oauth_unlink_keeps_the_last_factor_guard_after_a_fresh_proof() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;
    let test_email = dynamic_email();

    let Some((app, user_id, secret)) = setup_totp_oauth_app(&server, &test_email).await else {
        return;
    };

    sqlx::query(
        "INSERT INTO oauth_accounts (user_id, provider_id, provider_user_id, email) \
         VALUES ($1, 'google', $2, $3)",
    )
    .bind(user_id)
    .bind(format!("google-guard-{}", Uuid::new_v4()))
    .bind(&test_email)
    .execute(app.pool())
    .await
    .expect("link a google identity");

    let (session_row, raw) = app
        .state
        .session_service
        .create_session(user_id, "cookie", None, None)
        .await
        .expect("create a cookie session");
    let session = Session {
        sid: raw,
        csrf: session_row.csrf_token.expect("csrf token"),
    };

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/oauth/google/unlink",
            serde_json::json!({ "totp_code": next_totp_code(&secret) }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.json()["message"],
        "Cannot unlink the only authentication method"
    );
    assert_eq!(
        count_oauth_links(&app, user_id).await,
        1,
        "a guard rejection must keep the link"
    );
}

#[tokio::test]
async fn test_oauth_apple_form_post_callback() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();

    let now = Utc::now().timestamp();
    let claims = MockAppleClaims {
        iss: "https://appleid.apple.com".to_string(),
        aud: "com.example.app".to_string(),
        exp: now + 3600,
        iat: now,
        sub: "apple-form-post-001".to_string(),
        email: Some(test_email.clone()),
        email_verified: Some(serde_json::Value::Bool(true)),
    };
    let id_token = mint_test_apple_id_token("kid-apple-1", claims);

    Mock::given(method("POST"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "apple-at-test",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/auth/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "kid-apple-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": TEST_RSA_N,
                    "e": TEST_RSA_E
                }
            ]
        })))
        .mount(&server)
        .await;

    let apple_cfg = ProviderConfig {
        client_id: "com.example.app".to_string(),
        client_secret: "".to_string(),
        redirect_uri: "https://example.com/auth/oauth/apple/callback".to_string(),
        scopes: vec![],
        enabled: true,
        team_id: Some("TEAM123456".to_string()),
        key_id: Some("KEY1234567".to_string()),
        private_key: Some(TEST_EC_PEM.to_string()),
        ..Default::default()
    };

    let apple = AppleProvider::with_endpoints(
        &apple_cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/auth/token", server.uri()),
        format!("{}/auth/keys", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("apple".to_string(), Arc::new(apple));

    let Some(app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // Initiate Apple flow
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/apple")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // Apple form_post must survive a cross-site POST: SameSite=None; Secure.
    let apple_cookie = resp
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("oauth_state="))
        .expect("apple state cookie set on initiate");
    for attribute in ["SameSite=None", "Secure", "HttpOnly"] {
        assert!(
            apple_cookie.contains(attribute),
            "apple state cookie missing {attribute}: {apple_cookie}"
        );
    }

    // Apple form_post: POST /auth/oauth/apple/callback (no CSRF token, raw POST)
    let form_body = format!("code=apple_code_001&state={state_token}");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/apple/callback")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::from(form_body))
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let session_cookie = extract_cookie_value(&resp.headers, &app.state.config.session.cookie_name)
        .expect("session cookie set on Apple form_post callback");

    // Verify session
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oauth/accounts")
        .header(
            header::COOKIE,
            format!("{}={session_cookie}", app.state.config.session.cookie_name),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let accounts: Vec<serde_json::Value> = serde_json::from_str(&resp.body_str).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["provider_id"], "apple");
}

#[tokio::test]
async fn test_oauth_api_alias_routes() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_email = dynamic_email();
    let test_sub = format!("google-alias-{}", uuid::Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-alias-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": &test_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Alias User"
        })))
        .mount(&server)
        .await;

    let google_cfg = ProviderConfig {
        client_id: "google-id".to_string(),
        client_secret: "google-secret".to_string(),
        redirect_uri: "https://example.com/api/auth/oauth/google/callback".to_string(),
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

    // 1. Alias Initiate: POST /api/auth/oauth/google
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/oauth/google")
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 2. Alias Callback: GET /api/auth/oauth/google/callback
    let callback_uri =
        format!("/api/auth/oauth/google/callback?code=alias_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, format!("oauth_state={state_cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.json()["user_id"].is_string());
}

#[tokio::test]
async fn test_oauth_link_initiate_and_callback_flow() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_sub = format!("google-link-flow-{}", Uuid::new_v4());
    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-flow-link-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": test_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Link Flow User"
        })))
        .mount(&server)
        .await;

    let cfg = ProviderConfig {
        client_id: "google-flow-id".to_string(),
        client_secret: "google-flow-secret".to_string(),
        redirect_uri: "http://localhost:3000/auth/oauth/google/callback".to_string(),
        scopes: vec!["openid".to_string(), "email".to_string()],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };

    let google = GoogleProvider::with_endpoints(
        &cfg,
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

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(test_email)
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
        .as_deref()
        .expect("cookie session carries a csrf token");

    let session_cookie_name = &app.state.config.session.cookie_name;

    // 1. Authenticated initiate: POST /auth/oauth/google/link/initiate?redirect_url=/settings
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate?redirect_url=/settings")
        .header("x-csrf-token", csrf)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_token}; csrf_token={csrf}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 2. Provider returns to callback: GET /auth/oauth/google/callback
    let callback_uri = format!("/auth/oauth/google/callback?code=flow_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_token}; oauth_state={state_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    // Must redirect to /settings without re-issuing session cookies
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/settings")
    );

    let state_cleared = resp.headers.get_all(header::SET_COOKIE).iter().any(|v| {
        let s = v.to_str().unwrap_or("");
        s.contains("oauth_state=") && s.contains("Max-Age=0")
    });
    assert!(state_cleared, "state cookie must be cleared");

    let session_reissued = resp.headers.get_all(header::SET_COOKIE).iter().any(|v| {
        let s = v.to_str().unwrap_or("");
        s.contains(&format!("{session_cookie_name}=")) && !s.contains("Max-Age=0")
    });
    assert!(
        !session_reissued,
        "must not issue new session cookie on link"
    );

    // 3. Verify identity is linked to user_id in database
    let link: OAuthAccount = sqlx::query_as::<_, OAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, email, created_at, updated_at FROM oauth_accounts WHERE provider_id = 'google' AND provider_user_id = $1",
    )
    .bind(test_sub)
    .fetch_one(app.pool())
    .await
    .unwrap();

    assert_eq!(link.user_id, user_id);
    assert_eq!(link.provider_id, "google");
}

#[tokio::test]
async fn test_oauth_link_flow_passes_with_single_attempt_budget() {
    let _guard = DB_LOCK.lock().await;
    let server = MockServer::start().await;

    let test_sub = format!("google-link-budget-{}", Uuid::new_v4());
    let test_email = dynamic_email();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "goog-flow-budget-at",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": test_sub,
            "email": test_email,
            "email_verified": true,
            "name": "Budget Flow User"
        })))
        .mount(&server)
        .await;

    let cfg = ProviderConfig {
        client_id: "google-budget-id".to_string(),
        client_secret: "google-budget-secret".to_string(),
        redirect_uri: "http://localhost:3000/auth/oauth/google/callback".to_string(),
        scopes: vec!["openid".to_string(), "email".to_string()],
        enabled: true,
        team_id: None,
        key_id: None,
        private_key: None,
        ..Default::default()
    };

    let google = GoogleProvider::with_endpoints(
        &cfg,
        reqwest::Client::new(),
        format!("{}/auth", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/userinfo", server.uri()),
    )
    .unwrap();

    let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
    providers.insert("google".to_string(), Arc::new(google));

    let Some(mut app) = setup_oauth_test_app(providers).await else {
        return;
    };

    // Tightest valid budget: initiate and callback must each pass exactly once.
    app.state.config.rate_limit.enabled = true;
    app.state.config.rate_limit.max_attempts = 1;
    app.state.rate_limiter = Arc::new(
        RateLimiter::with_config(
            app.state.config.rate_limit.clone(),
            app.state.store().shared_state_store(),
        )
        .expect("valid rate limit config"),
    );
    app.router = metal_auth::handler::create_router(app.state.clone()).unwrap();

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, email_verified) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(test_email)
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
        .as_deref()
        .expect("cookie session carries a csrf token");

    let session_cookie_name = &app.state.config.session.cookie_name;

    // 1. Authenticated initiate: POST /auth/oauth/google/link/initiate?redirect_url=/settings
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/oauth/google/link/initiate?redirect_url=/settings")
        .header("x-csrf-token", csrf)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_token}; csrf_token={csrf}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.status(), StatusCode::FOUND);
    let state_token = extract_state_from_location(&resp.headers);
    let state_cookie = extract_cookie_value(&resp.headers, "oauth_state").unwrap();

    // 2. Provider returns to callback: GET /auth/oauth/google/callback
    let callback_uri = format!("/auth/oauth/google/callback?code=flow_code&state={state_token}");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&callback_uri)
        .header(
            header::COOKIE,
            format!("{session_cookie_name}={session_token}; oauth_state={state_cookie}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.dispatch(req).await;

    // Single-attempt budget must admit the callback, not 429 it.
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.status(), StatusCode::FOUND);

    // 3. Identity is linked to user_id in database
    let link: OAuthAccount = sqlx::query_as::<_, OAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, email, created_at, updated_at FROM oauth_accounts WHERE provider_id = 'google' AND provider_user_id = $1",
    )
    .bind(test_sub)
    .fetch_one(app.pool())
    .await
    .unwrap();

    assert_eq!(link.user_id, user_id);
    assert_eq!(link.provider_id, "google");
}
