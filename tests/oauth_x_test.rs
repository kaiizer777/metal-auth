use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use metal_auth::oauth::provider::{OAuthProvider, TokenResponse};
use metal_auth::oauth::x::XProvider;
use metal_auth::{AppError, ProviderConfig};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn base_config() -> ProviderConfig {
    ProviderConfig {
        client_id: "x-client-id".to_string(),
        client_secret: "x-client-secret".to_string(),
        redirect_uri: "https://app.example.com/auth/x/callback".to_string(),
        scopes: vec![],
        enabled: true,
        ..Default::default()
    }
}

fn provider_with_server(cfg: &ProviderConfig, server: &MockServer) -> XProvider {
    XProvider::with_endpoints(
        cfg,
        reqwest::Client::new(),
        format!("{}/i/oauth2/authorize", server.uri()),
        format!("{}/2/oauth2/token", server.uri()),
        format!("{}/2/users/me", server.uri()),
    )
    .expect("construct XProvider")
}

fn bearer_token(access_token: &str) -> TokenResponse {
    TokenResponse {
        access_token: access_token.to_string(),
        token_type: "bearer".to_string(),
        refresh_token: None,
        expires_in: Some(7200),
        id_token: None,
        raw: HashMap::new(),
    }
}

#[test]
fn auth_url_includes_pkce_state_and_scopes() {
    let provider =
        XProvider::new(&base_config(), reqwest::Client::new()).expect("construct XProvider");
    assert_eq!(provider.id(), "x");

    let url = reqwest::Url::parse(&provider.auth_url("x-state", "x-chal")).expect("valid url");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("x-client-id")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("https://app.example.com/auth/x/callback")
    );
    assert_eq!(
        query.get("scope").map(String::as_str),
        Some("tweet.read users.read users.email offline.access")
    );
    assert_eq!(query.get("state").map(String::as_str), Some("x-state"));
    assert_eq!(
        query.get("code_challenge").map(String::as_str),
        Some("x-chal")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
}

#[tokio::test]
async fn exchange_code_sends_http_basic_auth_and_code_verifier() {
    let server = MockServer::start().await;
    let expected_basic = format!("Basic {}", STANDARD.encode("x-client-id:x-client-secret"));

    Mock::given(method("POST"))
        .and(path("/2/oauth2/token"))
        .and(header("authorization", expected_basic.as_str()))
        .and(body_string_contains("code=x-code-1"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code_verifier=x-verifier-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "bearer",
            "expires_in": 7200,
            "access_token": "x-at-123",
            "refresh_token": "x-rt-456",
            "scope": "tweet.read users.read"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);
    let tokens = provider
        .exchange_code("x-code-1", "x-verifier-1")
        .await
        .expect("exchange_code");

    assert_eq!(tokens.access_token, "x-at-123");
    assert_eq!(tokens.refresh_token.as_deref(), Some("x-rt-456"));
    server.verify().await;
}

#[tokio::test]
async fn fetch_user_info_parses_data_and_leaves_omitted_email_as_none() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/2/users/me"))
        .and(header("authorization", "Bearer x-at-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "id": "2244994945",
                "name": "X Dev",
                "username": "XDevelopers",
                "profile_image_url": "https://pbs.twimg.com/profile_images/1/avatar.jpg"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2/users/me"))
        .and(header("authorization", "Bearer x-at-fallback"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "id": "998877",
                "name": "",
                "username": "handle_only",
                "profile_image_url": null
            }
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);

    let user = provider
        .fetch_user_info(&bearer_token("x-at-123"))
        .await
        .expect("fetch_user_info");
    assert_eq!(user.provider_id, "x");
    assert_eq!(user.provider_user_id, "2244994945");
    assert_eq!(user.email, None);
    assert!(!user.email_verified);
    assert_eq!(user.name.as_deref(), Some("X Dev"));
    assert_eq!(
        user.avatar_url.as_deref(),
        Some("https://pbs.twimg.com/profile_images/1/avatar.jpg")
    );

    let fallback = provider
        .fetch_user_info(&bearer_token("x-at-fallback"))
        .await
        .expect("username fallback");
    assert_eq!(fallback.name.as_deref(), Some("handle_only"));
    assert_eq!(fallback.email, None);
    assert!(!fallback.email_verified);
    assert_eq!(fallback.avatar_url, None);
}

#[tokio::test]
async fn rejects_empty_access_token_and_maps_429_to_rate_limit_exceeded() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/2/oauth2/token"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2/users/me"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);

    let empty_err = provider
        .fetch_user_info(&bearer_token(""))
        .await
        .unwrap_err();
    assert!(matches!(empty_err, AppError::OAuthProviderError));

    let token_429 = provider
        .exchange_code("code", "verifier")
        .await
        .unwrap_err();
    assert!(matches!(token_429, AppError::OAuthRateLimitExceeded { .. }));

    let user_429 = provider
        .fetch_user_info(&bearer_token("at-123"))
        .await
        .unwrap_err();
    assert!(matches!(user_429, AppError::OAuthRateLimitExceeded { .. }));
}
