use std::collections::HashMap;

use async_trait::async_trait;
use serde::Deserialize;

use crate::config::ProviderConfig;
use crate::error::AppError;
use crate::oauth::provider::{
    OAuthProvider, TokenResponse, USER_AGENT, UserInfo, authorize_url, get_json_limited,
    map_http_status, parse_endpoint, read_json_limited, scopes_or_default, token_from_raw,
};

pub const X_AUTH_ENDPOINT: &str = "https://twitter.com/i/oauth2/authorize";
pub const X_TOKEN_ENDPOINT: &str = "https://api.twitter.com/2/oauth2/token";
pub const X_USER_ENDPOINT: &str = "https://api.twitter.com/2/users/me?user.fields=id,name,username,profile_image_url,confirmed_email";

const ID: &str = "x";
const DEFAULT_SCOPES: &[&str] = &["tweet.read", "users.read", "users.email", "offline.access"];

#[derive(Debug, Deserialize)]
struct XUserResponse {
    data: XUserData,
}

#[derive(Debug, Deserialize)]
struct XUserData {
    id: String,
    #[serde(default)]
    name: Option<String>,
    username: String,
    #[serde(default)]
    profile_image_url: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    confirmed_email: Option<String>,
}

#[derive(Clone, Debug)]
pub struct XProvider {
    cfg: ProviderConfig,
    client: reqwest::Client,
    auth_url: reqwest::Url,
    token_url: String,
    user_url: String,
}

impl XProvider {
    fn build(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: String,
        token_url: String,
        user_url: String,
    ) -> Result<Self, AppError> {
        Ok(Self {
            cfg: cfg.clone(),
            client,
            auth_url: parse_endpoint(&auth_url)?,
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
                .unwrap_or(X_AUTH_ENDPOINT)
                .to_string(),
            cfg.token_url
                .as_deref()
                .unwrap_or(X_TOKEN_ENDPOINT)
                .to_string(),
            cfg.userinfo_url
                .as_deref()
                .unwrap_or(X_USER_ENDPOINT)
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

#[async_trait]
impl OAuthProvider for XProvider {
    fn id(&self) -> &'static str {
        ID
    }

    fn auth_url(&self, state: &str, code_challenge: &str) -> String {
        let scope = scopes_or_default(&self.cfg.scopes, DEFAULT_SCOPES);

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
        // X OAuth 2.0 confidential clients authenticate via RFC 6749 §2.3.1 HTTP Basic Auth.
        let params = [
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
            ("code_verifier", code_verifier),
        ];

        let resp = self
            .client
            .post(&self.token_url)
            .basic_auth(&self.cfg.client_id, Some(&self.cfg.client_secret))
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .form(&params)
            .send()
            .await
            .map_err(|_| AppError::OAuthProviderError)?;

        map_http_status(&resp)?;

        let raw: HashMap<String, serde_json::Value> = read_json_limited(resp).await?;

        if let Some(err) = raw.get("error")
            && !err.is_null()
        {
            return Err(AppError::OAuthProviderError);
        }

        Ok(token_from_raw(raw))
    }

    async fn fetch_user_info(&self, tokens: &TokenResponse) -> Result<UserInfo, AppError> {
        if tokens.access_token.is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        let payload: XUserResponse = get_json_limited(
            &self.client,
            &self.user_url,
            "application/json",
            Some(&tokens.access_token),
        )
        .await?;
        let data = payload.data;

        if data.id.trim().is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        // Standard X API v2 access omits email; never synthesize placeholder addresses.
        let confirmed_email = data.confirmed_email.filter(|e| !e.trim().is_empty());
        let raw_email = data.email.filter(|e| !e.trim().is_empty());
        let (email, email_verified) = match confirmed_email {
            Some(e) => (Some(e), true),
            None => (raw_email, false),
        };

        let name = data
            .name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| (!data.username.trim().is_empty()).then_some(data.username));

        let avatar_url = data.profile_image_url.filter(|u| !u.trim().is_empty());

        Ok(UserInfo {
            provider_id: ID.to_string(),
            provider_user_id: data.id,
            email,
            email_verified,
            name,
            avatar_url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_x_config() -> ProviderConfig {
        ProviderConfig {
            client_id: "x-client-id".to_string(),
            client_secret: "x-client-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/x/callback".to_string(),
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
            access_token: "x-at-123".to_string(),
            token_type: "bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: None,
            raw: HashMap::new(),
        }
    }

    #[test]
    fn x_auth_url_parameters() {
        let p = XProvider::new(&test_x_config(), reqwest::Client::new()).unwrap();
        let auth_url = p.auth_url("state123", "challenge123");

        let url = reqwest::Url::parse(&auth_url).expect("valid auth url");
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("twitter.com"));
        assert_eq!(url.path(), "/i/oauth2/authorize");

        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(q.get("client_id").map(String::as_str), Some("x-client-id"));
        assert_eq!(
            q.get("redirect_uri").map(String::as_str),
            Some("https://app.example.com/auth/x/callback")
        );
        assert_eq!(
            q.get("scope").map(String::as_str),
            Some("tweet.read users.read users.email offline.access")
        );
        assert_eq!(q.get("state").map(String::as_str), Some("state123"));
        assert_eq!(
            q.get("code_challenge").map(String::as_str),
            Some("challenge123")
        );
        assert_eq!(
            q.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );

        let mut custom_cfg = test_x_config();
        custom_cfg.scopes = vec!["users.read".to_string()];
        let p_custom = XProvider::new(&custom_cfg, reqwest::Client::new()).unwrap();
        let custom_url = reqwest::Url::parse(&p_custom.auth_url("s", "c")).unwrap();
        let custom_q: HashMap<_, _> = custom_url.query_pairs().into_owned().collect();
        assert_eq!(
            custom_q.get("scope").map(String::as_str),
            Some("users.read")
        );
    }

    #[test]
    fn x_rejects_malformed_auth_endpoint() {
        let err = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            "not a url",
            X_TOKEN_ENDPOINT,
            X_USER_ENDPOINT,
        )
        .expect_err("malformed endpoint must fail construction");
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn x_token_exchange_uses_basic_auth_and_parses_tokens() {
        let server = MockServer::start().await;
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("x-client-id:x-client-secret")
        );

        Mock::given(method("POST"))
            .and(path("/2/oauth2/token"))
            .and(header("Authorization", expected_basic.as_str()))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=x_code_1"))
            .and(body_string_contains("code_verifier=x_verifier_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token_type": "bearer",
                "expires_in": 7200,
                "access_token": "x-at-999",
                "refresh_token": "x-rt-888"
            })))
            .mount(&server)
            .await;

        let p = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            format!("{}/2/oauth2/token", server.uri()),
            X_USER_ENDPOINT,
        )
        .unwrap();

        let tok = p.exchange_code("x_code_1", "x_verifier_1").await.unwrap();
        assert_eq!(tok.access_token, "x-at-999");
        assert_eq!(tok.token_type, "bearer");
        assert_eq!(tok.refresh_token.as_deref(), Some("x-rt-888"));
        assert_eq!(tok.expires_in, Some(7200));
    }

    #[tokio::test]
    async fn x_token_exchange_maps_429_and_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/token-429"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let p_429 = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            format!("{}/token-429", server.uri()),
            X_USER_ENDPOINT,
        )
        .unwrap();

        let err = p_429.exchange_code("c", "v").await.unwrap_err();
        assert!(matches!(err, AppError::OAuthRateLimitExceeded { .. }));

        Mock::given(method("POST"))
            .and(path("/token-400"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;

        let p_400 = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            format!("{}/token-400", server.uri()),
            X_USER_ENDPOINT,
        )
        .unwrap();

        let err = p_400.exchange_code("c", "v").await.unwrap_err();
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn x_profile_standard_without_email_and_with_elevated_email() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/2/users/me"))
            .and(header("Authorization", "Bearer x-at-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": "2244994945",
                    "name": "X Dev",
                    "username": "XDevelopers",
                    "profile_image_url": "https://pbs.twimg.com/profile_images/123/avatar.jpg"
                }
            })))
            .mount(&server)
            .await;

        let p = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            X_TOKEN_ENDPOINT,
            format!("{}/2/users/me", server.uri()),
        )
        .unwrap();

        let user = p.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(user.provider_id, "x");
        assert_eq!(user.provider_user_id, "2244994945");
        assert_eq!(user.email, None);
        assert!(!user.email_verified);
        assert_eq!(user.name.as_deref(), Some("X Dev"));
        assert_eq!(
            user.avatar_url.as_deref(),
            Some("https://pbs.twimg.com/profile_images/123/avatar.jpg")
        );

        Mock::given(method("GET"))
            .and(path("/2/users/me-elevated"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": "2244994945",
                    "name": "",
                    "username": "XDevelopers",
                    "confirmed_email": "dev@x.com"
                }
            })))
            .mount(&server)
            .await;

        let p_elevated = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            X_TOKEN_ENDPOINT,
            format!("{}/2/users/me-elevated", server.uri()),
        )
        .unwrap();

        let user_elevated = p_elevated.fetch_user_info(&dummy_token()).await.unwrap();
        assert_eq!(user_elevated.email.as_deref(), Some("dev@x.com"));
        assert!(user_elevated.email_verified);
        assert_eq!(user_elevated.name.as_deref(), Some("XDevelopers"));
        assert_eq!(user_elevated.avatar_url, None);
    }

    #[tokio::test]
    async fn x_profile_maps_429_and_rejects_empty_token() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/2/users/me-429"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let p_429 = XProvider::with_endpoints(
            &test_x_config(),
            reqwest::Client::new(),
            X_AUTH_ENDPOINT,
            X_TOKEN_ENDPOINT,
            format!("{}/2/users/me-429", server.uri()),
        )
        .unwrap();

        let err = p_429.fetch_user_info(&dummy_token()).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthRateLimitExceeded { .. }));

        let mut empty_tok = dummy_token();
        empty_tok.access_token.clear();
        let err = p_429.fetch_user_info(&empty_tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[test]
    fn new_honors_endpoint_overrides() {
        let mut cfg = test_x_config();
        cfg.auth_url = Some("https://override.test/auth".into());
        cfg.token_url = Some("https://override.test/token".into());
        cfg.userinfo_url = Some("https://override.test/userinfo".into());

        let p = XProvider::new(&cfg, reqwest::Client::new()).unwrap();
        assert_eq!(p.auth_url.as_str(), "https://override.test/auth");
        assert_eq!(p.token_url, "https://override.test/token");
        assert_eq!(p.user_url, "https://override.test/userinfo");
    }

    #[test]
    fn x_user_endpoint_requests_confirmed_email_field() {
        let parsed = reqwest::Url::parse(X_USER_ENDPOINT).expect("valid X_USER_ENDPOINT");
        let user_fields = parsed
            .query_pairs()
            .find(|(k, _)| k == "user.fields")
            .map(|(_, v)| v.into_owned())
            .expect("X_USER_ENDPOINT must include user.fields");
        assert!(
            user_fields.split(',').any(|f| f == "confirmed_email"),
            "user.fields missing confirmed_email: {user_fields}"
        );
    }
}
