use std::collections::HashMap;

use metal_auth::oauth::discord::DiscordProvider;
use metal_auth::oauth::provider::{OAuthProvider, TokenResponse};
use metal_auth::{AppError, ProviderConfig};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn base_config() -> ProviderConfig {
    ProviderConfig {
        client_id: "discord-client-id".to_string(),
        client_secret: "discord-client-secret".to_string(),
        redirect_uri: "https://app.example.com/auth/discord/callback".to_string(),
        scopes: vec![],
        enabled: true,
        ..Default::default()
    }
}

fn provider_with_server(cfg: &ProviderConfig, server: &MockServer) -> DiscordProvider {
    DiscordProvider::with_endpoints(
        cfg,
        reqwest::Client::new(),
        format!("{}/oauth2/authorize", server.uri()),
        format!("{}/oauth2/token", server.uri()),
        format!("{}/users/@me", server.uri()),
    )
    .expect("construct DiscordProvider")
}

fn bearer_token(access_token: &str) -> TokenResponse {
    TokenResponse {
        access_token: access_token.to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        expires_in: Some(604800),
        id_token: None,
        raw: HashMap::new(),
    }
}

#[test]
fn auth_url_includes_pkce_state_and_scopes() {
    let provider = DiscordProvider::with_endpoints(
        &base_config(),
        reqwest::Client::new(),
        "https://discord.com/api/oauth2/authorize",
        "https://discord.com/api/oauth2/token",
        "https://discord.com/api/users/@me",
    )
    .expect("construct DiscordProvider");

    assert_eq!(provider.id(), "discord");

    let url = reqwest::Url::parse(&provider.auth_url("state-abc", "chal-xyz")).expect("valid url");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("discord-client-id")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("https://app.example.com/auth/discord/callback")
    );
    assert_eq!(
        query.get("scope").map(String::as_str),
        Some("identify email")
    );
    assert_eq!(query.get("state").map(String::as_str), Some("state-abc"));
    assert_eq!(
        query.get("code_challenge").map(String::as_str),
        Some("chal-xyz")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );

    let mut custom = base_config();
    custom.scopes = vec!["identify".to_string(), "guilds".to_string()];
    let custom_provider = DiscordProvider::with_endpoints(
        &custom,
        reqwest::Client::new(),
        "https://discord.com/api/oauth2/authorize",
        "https://discord.com/api/oauth2/token",
        "https://discord.com/api/users/@me",
    )
    .expect("construct custom DiscordProvider");
    let custom_url =
        reqwest::Url::parse(&custom_provider.auth_url("s", "c")).expect("valid custom url");
    let custom_q: HashMap<_, _> = custom_url.query_pairs().into_owned().collect();
    assert_eq!(
        custom_q.get("scope").map(String::as_str),
        Some("identify guilds email")
    );
}

#[tokio::test]
async fn exchange_code_posts_form_and_parses_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=discord-code-1"))
        .and(body_string_contains("code_verifier=pkce-ver-1"))
        .and(body_string_contains("client_id=discord-client-id"))
        .and(body_string_contains("client_secret=discord-client-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "discord-at-123",
            "token_type": "Bearer",
            "expires_in": 604800,
            "refresh_token": "discord-rt-456",
            "scope": "identify email"
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);
    let tokens = provider
        .exchange_code("discord-code-1", "pkce-ver-1")
        .await
        .expect("exchange_code");

    assert_eq!(tokens.access_token, "discord-at-123");
    assert_eq!(tokens.refresh_token.as_deref(), Some("discord-rt-456"));
    assert_eq!(tokens.expires_in, Some(604800));
}

#[tokio::test]
async fn fetch_user_info_parses_snowflake_profile_and_avatar_variants() {
    let server = MockServer::start().await;

    // Static avatar (.png)
    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-static"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "80351110224678912",
            "username": "nelly",
            "global_name": "Nelly",
            "discriminator": "0",
            "avatar": "1234567890abcdef",
            "email": "nelly@discord.com",
            "verified": true
        })))
        .mount(&server)
        .await;

    // Animated avatar (a_ -> .gif) and username fallback when global_name is null
    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-animated"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "80351110224678912",
            "username": "nelly",
            "global_name": null,
            "discriminator": "0",
            "avatar": "a_1234567890abcdef",
            "email": "nelly@discord.com",
            "verified": true
        })))
        .mount(&server)
        .await;

    // Null avatar with legacy discriminator -> discriminator % 5
    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-legacy-embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "80351110224678912",
            "username": "legacy",
            "discriminator": "1337",
            "avatar": null,
            "email": "legacy@discord.com",
            "verified": true
        })))
        .mount(&server)
        .await;

    // Null avatar with pomelo discriminator "0" -> (snowflake >> 22) % 6
    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-pomelo-embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "80351110224678912",
            "username": "pomelo",
            "discriminator": "0",
            "avatar": null,
            "email": "pomelo@discord.com",
            "verified": true
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);

    let static_user = provider
        .fetch_user_info(&bearer_token("tok-static"))
        .await
        .expect("static avatar user");
    assert_eq!(static_user.provider_id, "discord");
    assert_eq!(static_user.provider_user_id, "80351110224678912");
    assert_eq!(static_user.email.as_deref(), Some("nelly@discord.com"));
    assert!(static_user.email_verified);
    assert_eq!(static_user.name.as_deref(), Some("Nelly"));
    assert_eq!(
        static_user.avatar_url.as_deref(),
        Some("https://cdn.discordapp.com/avatars/80351110224678912/1234567890abcdef.png")
    );

    let animated_user = provider
        .fetch_user_info(&bearer_token("tok-animated"))
        .await
        .expect("animated avatar user");
    assert_eq!(animated_user.name.as_deref(), Some("nelly"));
    assert_eq!(
        animated_user.avatar_url.as_deref(),
        Some("https://cdn.discordapp.com/avatars/80351110224678912/a_1234567890abcdef.gif")
    );

    let legacy_user = provider
        .fetch_user_info(&bearer_token("tok-legacy-embed"))
        .await
        .expect("legacy embed avatar");
    assert_eq!(
        legacy_user.avatar_url.as_deref(),
        Some("https://cdn.discordapp.com/embed/avatars/2.png")
    );

    let expected_pomelo_idx = (80351110224678912_u64 >> 22) % 6;
    let pomelo_user = provider
        .fetch_user_info(&bearer_token("tok-pomelo-embed"))
        .await
        .expect("pomelo embed avatar");
    assert_eq!(
        pomelo_user.avatar_url.as_deref(),
        Some(
            format!("https://cdn.discordapp.com/embed/avatars/{expected_pomelo_idx}.png").as_str()
        )
    );
}

#[tokio::test]
async fn fetch_user_info_rejects_unverified_or_missing_email() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-unverified"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "12345",
            "username": "user",
            "email": "user@discord.com",
            "verified": false
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
        .and(header("authorization", "Bearer tok-no-email"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "12345",
            "username": "user",
            "email": null,
            "verified": true
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(), &server);

    let err_unverified = provider
        .fetch_user_info(&bearer_token("tok-unverified"))
        .await
        .unwrap_err();
    assert!(matches!(err_unverified, AppError::OAuthEmailUnverified));

    let err_missing = provider
        .fetch_user_info(&bearer_token("tok-no-email"))
        .await
        .unwrap_err();
    assert!(matches!(err_missing, AppError::OAuthEmailUnverified));
}

#[tokio::test]
async fn rejects_empty_access_token_and_maps_429_to_rate_limit_exceeded() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/@me"))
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
