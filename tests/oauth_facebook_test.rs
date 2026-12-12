use std::collections::HashMap;

use metal_auth::oauth::facebook::{
    FACEBOOK_AUTH_ENDPOINT, FACEBOOK_DEBUG_TOKEN_ENDPOINT, FACEBOOK_TOKEN_ENDPOINT,
    FACEBOOK_USERINFO_ENDPOINT, FacebookProvider, compute_appsecret_proof,
};
use metal_auth::oauth::provider::{OAuthProvider, TokenResponse};
use metal_auth::{AppError, ProviderConfig};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn base_config() -> ProviderConfig {
    ProviderConfig {
        client_id: "1234567890".to_string(),
        client_secret: format!("fb-secret-{}", uuid::Uuid::new_v4()),
        redirect_uri: "https://app.example.com/auth/facebook/callback".to_string(),
        scopes: vec![],
        enabled: true,
        ..Default::default()
    }
}

fn provider_with_server(cfg: &ProviderConfig, server: &MockServer) -> FacebookProvider {
    FacebookProvider::with_endpoints(
        cfg,
        reqwest::Client::new(),
        format!("{}/v19.0/dialog/oauth", server.uri()),
        format!("{}/v19.0/oauth/access_token", server.uri()),
        format!("{}/v19.0/me", server.uri()),
        format!("{}/v19.0/debug_token", server.uri()),
    )
    .expect("construct FacebookProvider")
}

fn bearer_token(access_token: &str) -> TokenResponse {
    TokenResponse {
        access_token: access_token.to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        expires_in: Some(5184000),
        id_token: None,
        raw: HashMap::new(),
    }
}

#[test]
fn endpoints_pinned_to_v19_and_auth_url_includes_pkce_and_state() {
    assert!(FACEBOOK_AUTH_ENDPOINT.contains("/v19.0/"));
    assert!(FACEBOOK_TOKEN_ENDPOINT.contains("/v19.0/"));
    assert!(FACEBOOK_USERINFO_ENDPOINT.contains("/v19.0/"));
    assert!(FACEBOOK_DEBUG_TOKEN_ENDPOINT.contains("/v19.0/"));

    let provider = FacebookProvider::new(&base_config(), reqwest::Client::new())
        .expect("construct FacebookProvider");
    assert_eq!(provider.id(), "facebook");

    let url = reqwest::Url::parse(&provider.auth_url("fb-state", "fb-chal")).expect("valid url");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("1234567890")
    );
    assert_eq!(
        query.get("scope").map(String::as_str),
        Some("email public_profile")
    );
    assert_eq!(query.get("state").map(String::as_str), Some("fb-state"));
    assert_eq!(
        query.get("code_challenge").map(String::as_str),
        Some("fb-chal")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
}

#[test]
fn compute_appsecret_proof_produces_lowercase_hmac_sha256_and_rejects_empty() {
    let secret = uuid::Uuid::new_v4().to_string();
    let empty_secret = String::new();
    let proof = compute_appsecret_proof("fb-token", &secret).expect("valid proof");
    assert_eq!(proof.len(), 64);
    assert!(proof.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert_eq!(proof, compute_appsecret_proof("fb-token", &secret).unwrap());

    assert!(matches!(
        compute_appsecret_proof("", &secret).unwrap_err(),
        AppError::OAuthProviderError
    ));
    assert!(matches!(
        compute_appsecret_proof("fb-token", &empty_secret).unwrap_err(),
        AppError::OAuthProviderError
    ));
}

#[tokio::test]
async fn exchange_code_verifies_debug_token_with_appsecret_proof_for_string_and_numeric_app_id() {
    for app_id_json in [
        serde_json::json!("1234567890"),
        serde_json::json!(1234567890_u64),
    ] {
        let server = MockServer::start().await;
        let cfg = base_config();
        let access_token = "fb-access-token";
        let app_access_token = format!("{}|{}", cfg.client_id, cfg.client_secret);
        let expected_proof =
            compute_appsecret_proof(&app_access_token, &cfg.client_secret).unwrap();

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": access_token,
                "token_type": "bearer",
                "expires_in": 5184000
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .and(query_param("input_token", access_token))
            .and(query_param("access_token", app_access_token.as_str()))
            .and(query_param("appsecret_proof", expected_proof.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "is_valid": true,
                    "app_id": app_id_json
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = provider_with_server(&cfg, &server);
        let tokens = provider
            .exchange_code("fb-code", "fb-verifier")
            .await
            .expect("exchange_code");
        assert_eq!(tokens.access_token, access_token);
        server.verify().await;
    }
}

#[tokio::test]
async fn exchange_code_rejects_invalid_or_mismatched_debug_token() {
    for body in [
        serde_json::json!({ "data": { "is_valid": false, "app_id": "1234567890" } }),
        serde_json::json!({ "data": { "is_valid": true, "app_id": "9999999999" } }),
        serde_json::json!({ "data": { "is_valid": true, "app_id": 9999999999_u64 } }),
        serde_json::json!({ "data": { "is_valid": true } }),
    ] {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb-at",
                "token_type": "bearer"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let provider = provider_with_server(&base_config(), &server);
        let err = provider
            .exchange_code("code", "verifier")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthTokenExchangeFailed));
    }
}

#[tokio::test]
async fn fetch_user_info_sends_appsecret_proof_and_handles_present_or_omitted_email() {
    let server = MockServer::start().await;
    let cfg = base_config();
    let at_full = "fb-at-full";
    let proof_full = compute_appsecret_proof(at_full, &cfg.client_secret).unwrap();
    let at_no_email = "fb-at-no-email";
    let proof_no_email = compute_appsecret_proof(at_no_email, &cfg.client_secret).unwrap();

    Mock::given(method("GET"))
        .and(path("/v19.0/me"))
        .and(header(
            "authorization",
            format!("Bearer {at_full}").as_str(),
        ))
        .and(query_param("fields", "id,name,email,picture"))
        .and(query_param("appsecret_proof", proof_full.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fb-user-42",
            "name": "Ada Lovelace",
            "email": "ada@example.com",
            "picture": { "data": { "url": "https://cdn.fb.example/ada.jpg" } }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v19.0/me"))
        .and(header(
            "authorization",
            format!("Bearer {at_no_email}").as_str(),
        ))
        .and(query_param("appsecret_proof", proof_no_email.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fb-user-99",
            "name": "No Email User",
            "picture": null
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&cfg, &server);

    let full = provider
        .fetch_user_info(&bearer_token(at_full))
        .await
        .expect("full profile");
    assert_eq!(full.provider_id, "facebook");
    assert_eq!(full.provider_user_id, "fb-user-42");
    assert_eq!(full.email.as_deref(), Some("ada@example.com"));
    assert!(!full.email_verified);
    assert_eq!(full.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(
        full.avatar_url.as_deref(),
        Some("https://cdn.fb.example/ada.jpg")
    );

    let no_email = provider
        .fetch_user_info(&bearer_token(at_no_email))
        .await
        .expect("profile without email");
    assert_eq!(no_email.provider_user_id, "fb-user-99");
    assert_eq!(no_email.email, None);
    assert!(!no_email.email_verified);
    assert_eq!(no_email.avatar_url, None);

    let empty_err = provider
        .fetch_user_info(&bearer_token(""))
        .await
        .unwrap_err();
    assert!(matches!(empty_err, AppError::OAuthProviderError));
}
