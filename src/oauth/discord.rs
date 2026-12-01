use async_trait::async_trait;
use serde::Deserialize;

use crate::config::ProviderConfig;
use crate::error::AppError;
use crate::oauth::provider::{
    OAuthProvider, TokenResponse, UserInfo, authorize_url, get_json_limited, parse_endpoint,
    post_token_form, token_exchange_params,
};

pub const DISCORD_AUTH_ENDPOINT: &str = "https://discord.com/api/oauth2/authorize";
pub const DISCORD_TOKEN_ENDPOINT: &str = "https://discord.com/api/oauth2/token";
pub const DISCORD_USER_ENDPOINT: &str = "https://discord.com/api/users/@me";

const ID: &str = "discord";
const EMAIL_SCOPE: &str = "email";
const DEFAULT_SCOPES: &[&str] = &["identify", EMAIL_SCOPE];

#[derive(Debug, Deserialize)]
struct DiscordUser {
    id: String,
    username: String,
    #[serde(default)]
    global_name: Option<String>,
    #[serde(default)]
    discriminator: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    verified: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct DiscordProvider {
    cfg: ProviderConfig,
    client: reqwest::Client,
    auth_url: reqwest::Url,
    token_url: String,
    user_url: String,
}

impl DiscordProvider {
    fn build(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: String,
        token_url: String,
        user_url: String,
    ) -> Result<Self, AppError> {
        let parsed_auth = parse_endpoint(&auth_url)?;
        parse_endpoint(&token_url)?;
        parse_endpoint(&user_url)?;

        Ok(Self {
            cfg: cfg.clone(),
            client,
            auth_url: parsed_auth,
            token_url,
            user_url,
        })
    }

    pub fn new(cfg: &ProviderConfig, client: reqwest::Client) -> Result<Self, AppError> {
        Self::build(
            cfg,
            client,
            cfg.auth_url
                .as_deref()
                .unwrap_or(DISCORD_AUTH_ENDPOINT)
                .to_string(),
            cfg.token_url
                .as_deref()
                .unwrap_or(DISCORD_TOKEN_ENDPOINT)
                .to_string(),
            cfg.userinfo_url
                .as_deref()
                .unwrap_or(DISCORD_USER_ENDPOINT)
                .to_string(),
        )
    }

    pub fn with_endpoints(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        user_url: impl Into<String>,
    ) -> Result<Self, AppError> {
        Self::build(
            cfg,
            client,
            auth_url.into(),
            token_url.into(),
            user_url.into(),
        )
    }
}

fn discord_avatar_url(
    user_id: &str,
    avatar: Option<&str>,
    discriminator: Option<&str>,
) -> Option<String> {
    if let Some(hash) = avatar.filter(|h| !h.trim().is_empty()) {
        let ext = if hash.starts_with("a_") { "gif" } else { "png" };
        return Some(format!(
            "https://cdn.discordapp.com/avatars/{user_id}/{hash}.{ext}"
        ));
    }

    if let Some(disc) = discriminator.filter(|d| !d.trim().is_empty() && *d != "0")
        && let Ok(num) = disc.parse::<u64>()
    {
        return Some(format!(
            "https://cdn.discordapp.com/embed/avatars/{}.png",
            num % 5
        ));
    }

    user_id.parse::<u64>().ok().map(|snowflake| {
        format!(
            "https://cdn.discordapp.com/embed/avatars/{}.png",
            (snowflake >> 22) % 6
        )
    })
}

/// Discord `fetch_user_info` requires a verified email; append `email` when custom scopes omit it.
fn discord_scopes(configured: &[String]) -> String {
    if configured.is_empty() {
        return DEFAULT_SCOPES.join(" ");
    }

    let mut scopes = configured.to_vec();
    if !scopes.iter().any(|scope| scope == EMAIL_SCOPE) {
        scopes.push(EMAIL_SCOPE.to_string());
    }
    scopes.join(" ")
}

#[async_trait]
impl OAuthProvider for DiscordProvider {
    fn id(&self) -> &'static str {
        ID
    }

    fn auth_url(&self, state: &str, code_challenge: &str) -> String {
        let scope = discord_scopes(&self.cfg.scopes);

        let params = [
            ("response_type", "code"),
            ("client_id", self.cfg.client_id.as_str()),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ];

        authorize_url(&self.auth_url, &params)
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, AppError> {
        let params = token_exchange_params(
            &self.cfg.client_id,
            &self.cfg.client_secret,
            code,
            &self.cfg.redirect_uri,
            code_verifier,
        );

        post_token_form(&self.client, &self.token_url, &params).await
    }

    async fn fetch_user_info(&self, tokens: &TokenResponse) -> Result<UserInfo, AppError> {
        if tokens.access_token.is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        let user: DiscordUser = get_json_limited(
            &self.client,
            &self.user_url,
            "application/json",
            Some(&tokens.access_token),
        )
        .await?;

        if user.id.trim().is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        // Reject unverified or missing Discord emails before reaching service/DB layers.
        if user.verified != Some(true) {
            return Err(AppError::OAuthEmailUnverified);
        }
        let email = user
            .email
            .filter(|e| !e.trim().is_empty())
            .ok_or(AppError::OAuthEmailUnverified)?;

        let name = user
            .global_name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| (!user.username.trim().is_empty()).then_some(user.username));

        let avatar_url = discord_avatar_url(
            &user.id,
            user.avatar.as_deref(),
            user.discriminator.as_deref(),
        );

        Ok(UserInfo {
            provider_id: ID.to_string(),
            provider_user_id: user.id,
            email: Some(email),
            email_verified: true,
            name,
            avatar_url,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_discord_config() -> ProviderConfig {
        ProviderConfig {
            client_id: "discord-id".to_string(),
            client_secret: "discord-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/discord/callback".to_string(),
            scopes: vec![],
            enabled: true,
            team_id: None,
            key_id: None,
            private_key: None,
            ..Default::default()
        }
    }

    fn dummy_token() -> TokenResponse {
        TokenResponse {
            access_token: "disc-at-123".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: None,
            raw: HashMap::new(),
        }
    }

    #[test]
    fn discord_auth_url_parameters() {
        let p = DiscordProvider::new(&test_discord_config(), reqwest::Client::new()).unwrap();
        let auth_url = p.auth_url("state123", "challenge123");

        let url = reqwest::Url::parse(&auth_url).expect("valid auth url");
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("discord.com"));
        assert_eq!(url.path(), "/api/oauth2/authorize");

        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(q.get("client_id").map(String::as_str), Some("discord-id"));
        assert_eq!(
            q.get("redirect_uri").map(String::as_str),
            Some("https://app.example.com/auth/discord/callback")
        );
        assert_eq!(q.get("scope").map(String::as_str), Some("identify email"));
        assert_eq!(q.get("state").map(String::as_str), Some("state123"));
        assert_eq!(
            q.get("code_challenge").map(String::as_str),
            Some("challenge123")
        );
        assert_eq!(
            q.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );

        let mut custom_cfg = test_discord_config();
        custom_cfg.scopes = vec!["identify".to_string()];
        let p_custom = DiscordProvider::new(&custom_cfg, reqwest::Client::new()).unwrap();
        let custom_url = reqwest::Url::parse(&p_custom.auth_url("s", "c")).unwrap();
        let custom_q: HashMap<_, _> = custom_url.query_pairs().into_owned().collect();
        assert_eq!(
            custom_q.get("scope").map(String::as_str),
            Some("identify email")
        );
    }

    #[test]
    fn discord_rejects_malformed_auth_endpoint() {
        let err = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            "not a url",
            DISCORD_TOKEN_ENDPOINT,
            DISCORD_USER_ENDPOINT,
        )
        .expect_err("malformed endpoint must fail construction");
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn discord_token_exchange_success() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/token"))
            .and(header("Accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "disc-at-999",
                "token_type": "Bearer",
                "refresh_token": "disc-rt-111",
                "expires_in": 604800
            })))
            .mount(&server)
            .await;

        let p = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            format!("{}/token", server.uri()),
            DISCORD_USER_ENDPOINT,
        )
        .unwrap();

        let tok = p.exchange_code("code123", "verifier123").await.unwrap();
        assert_eq!(tok.access_token, "disc-at-999");
        assert_eq!(tok.token_type, "Bearer");
        assert_eq!(tok.refresh_token.as_deref(), Some("disc-rt-111"));
        assert_eq!(tok.expires_in, Some(604_800));
    }

    #[tokio::test]
    async fn discord_token_exchange_maps_429_and_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/token-429"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let p_429 = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            format!("{}/token-429", server.uri()),
            DISCORD_USER_ENDPOINT,
        )
        .unwrap();

        let err = p_429.exchange_code("c", "v").await.unwrap_err();
        assert!(matches!(err, AppError::OAuthRateLimitExceeded { .. }));

        Mock::given(method("POST"))
            .and(path("/token-400"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant"
            })))
            .mount(&server)
            .await;

        let p_400 = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            format!("{}/token-400", server.uri()),
            DISCORD_USER_ENDPOINT,
        )
        .unwrap();

        let err = p_400.exchange_code("c", "v").await.unwrap_err();
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn discord_profile_animated_static_and_default_avatars() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/me-animated"))
            .and(header("Authorization", "Bearer disc-at-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "global_name": "Nelly",
                "discriminator": "0",
                "avatar": "a_1234567890abcdef",
                "email": "nelly@discord.com",
                "verified": true
            })))
            .mount(&server)
            .await;

        let p_anim = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-animated", server.uri()),
        )
        .unwrap();

        let u_anim = p_anim.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(u_anim.provider_id, "discord");
        assert_eq!(u_anim.provider_user_id, "80351110224678912");
        assert_eq!(u_anim.email.as_deref(), Some("nelly@discord.com"));
        assert!(u_anim.email_verified);
        assert_eq!(u_anim.name.as_deref(), Some("Nelly"));
        assert_eq!(
            u_anim.avatar_url.as_deref(),
            Some("https://cdn.discordapp.com/avatars/80351110224678912/a_1234567890abcdef.gif")
        );

        Mock::given(method("GET"))
            .and(path("/me-static"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "global_name": "",
                "discriminator": "0",
                "avatar": "static_hash",
                "email": "nelly@discord.com",
                "verified": true
            })))
            .mount(&server)
            .await;

        let p_static = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-static", server.uri()),
        )
        .unwrap();

        let u_static = p_static.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(u_static.name.as_deref(), Some("nelly"));
        assert_eq!(
            u_static.avatar_url.as_deref(),
            Some("https://cdn.discordapp.com/avatars/80351110224678912/static_hash.png")
        );

        // Pomelo default avatar: (80351110224678912 >> 22) % 6 == 5
        Mock::given(method("GET"))
            .and(path("/me-pomelo-default"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "discriminator": "0",
                "avatar": null,
                "email": "nelly@discord.com",
                "verified": true
            })))
            .mount(&server)
            .await;

        let p_pomelo = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-pomelo-default", server.uri()),
        )
        .unwrap();

        let u_pomelo = p_pomelo.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(
            u_pomelo.avatar_url.as_deref(),
            Some("https://cdn.discordapp.com/embed/avatars/5.png")
        );

        // Legacy discriminator default avatar: 1337 % 5 == 2
        Mock::given(method("GET"))
            .and(path("/me-legacy-default"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "discriminator": "1337",
                "avatar": null,
                "email": "nelly@discord.com",
                "verified": true
            })))
            .mount(&server)
            .await;

        let p_legacy = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-legacy-default", server.uri()),
        )
        .unwrap();

        let u_legacy = p_legacy.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(
            u_legacy.avatar_url.as_deref(),
            Some("https://cdn.discordapp.com/embed/avatars/2.png")
        );
    }

    #[tokio::test]
    async fn discord_rejects_unverified_missing_email_and_429() {
        let server = MockServer::start().await;

        // 1. Unverified email
        Mock::given(method("GET"))
            .and(path("/me-unverified"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "email": "nelly@discord.com",
                "verified": false
            })))
            .mount(&server)
            .await;

        let p_unverified = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-unverified", server.uri()),
        )
        .unwrap();

        let err = p_unverified
            .fetch_user_info(&dummy_token())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthEmailUnverified));

        // 2. Missing email even with verified: true
        Mock::given(method("GET"))
            .and(path("/me-no-email"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "80351110224678912",
                "username": "nelly",
                "verified": true
            })))
            .mount(&server)
            .await;

        let p_no_email = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-no-email", server.uri()),
        )
        .unwrap();

        let err = p_no_email
            .fetch_user_info(&dummy_token())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthEmailUnverified));

        // 3. Empty access token makes no HTTP request
        let mut empty_tok = dummy_token();
        empty_tok.access_token.clear();
        let err = p_no_email.fetch_user_info(&empty_tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthProviderError));

        // 4. Profile 429
        Mock::given(method("GET"))
            .and(path("/me-429"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let p_429 = DiscordProvider::with_endpoints(
            &test_discord_config(),
            reqwest::Client::new(),
            DISCORD_AUTH_ENDPOINT,
            DISCORD_TOKEN_ENDPOINT,
            format!("{}/me-429", server.uri()),
        )
        .unwrap();

        let err = p_429.fetch_user_info(&dummy_token()).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthRateLimitExceeded { .. }));
    }

    #[test]
    fn new_honors_endpoint_overrides() {
        let mut cfg = test_discord_config();
        cfg.auth_url = Some("https://override.test/auth".into());
        cfg.token_url = Some("https://override.test/token".into());
        cfg.userinfo_url = Some("https://override.test/userinfo".into());

        let p = DiscordProvider::new(&cfg, reqwest::Client::new()).unwrap();
        assert_eq!(p.auth_url.as_str(), "https://override.test/auth");
        assert_eq!(p.token_url, "https://override.test/token");
        assert_eq!(p.user_url, "https://override.test/userinfo");
    }

    #[test]
    fn rejects_malformed_token_and_userinfo_endpoints() {
        let mut bad_token_cfg = test_discord_config();
        bad_token_cfg.token_url = Some("not-a-valid-url".into());
        assert!(matches!(
            DiscordProvider::new(&bad_token_cfg, reqwest::Client::new()),
            Err(AppError::OAuthProviderError)
        ));

        let mut bad_user_cfg = test_discord_config();
        bad_user_cfg.userinfo_url = Some("not-a-valid-url".into());
        assert!(matches!(
            DiscordProvider::new(&bad_user_cfg, reqwest::Client::new()),
            Err(AppError::OAuthProviderError)
        ));
    }
}
