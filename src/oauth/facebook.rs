use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::ProviderConfig;
use crate::error::AppError;
use crate::oauth::provider::{
    OAuthProvider, TokenResponse, UserInfo, authorize_url, get_json_limited, parse_endpoint,
    post_token_form, scopes_or_default, token_exchange_params,
};

pub const FACEBOOK_AUTH_ENDPOINT: &str = "https://www.facebook.com/v19.0/dialog/oauth";
pub const FACEBOOK_TOKEN_ENDPOINT: &str = "https://graph.facebook.com/v19.0/oauth/access_token";
pub const FACEBOOK_USERINFO_ENDPOINT: &str = "https://graph.facebook.com/v19.0/me";
pub const FACEBOOK_DEBUG_TOKEN_ENDPOINT: &str = "https://graph.facebook.com/v19.0/debug_token";

const ID: &str = "facebook";
const DEFAULT_SCOPES: &[&str] = &["email", "public_profile"];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Deserialize)]
struct DebugTokenResponse {
    data: DebugTokenData,
}

#[derive(Debug, Deserialize)]
struct DebugTokenData {
    #[serde(default)]
    is_valid: bool,
    #[serde(default)]
    app_id: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct FacebookProfile {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    picture: Option<FacebookPicture>,
}

#[derive(Debug, Deserialize)]
struct FacebookPicture {
    #[serde(default)]
    data: Option<FacebookPictureData>,
}

#[derive(Debug, Deserialize)]
struct FacebookPictureData {
    #[serde(default)]
    url: Option<String>,
}

/// Computes Facebook's `appsecret_proof` (`HMAC-SHA256(access_token, client_secret)`) as lowercase hex.
pub fn compute_appsecret_proof(
    access_token: &str,
    client_secret: &str,
) -> Result<String, AppError> {
    if access_token.is_empty() || client_secret.is_empty() {
        return Err(AppError::OAuthProviderError);
    }

    let mut mac = HmacSha256::new_from_slice(client_secret.as_bytes())
        .map_err(|_| AppError::OAuthProviderError)?;
    mac.update(access_token.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[derive(Clone)]
pub struct FacebookProvider {
    cfg: ProviderConfig,
    client: reqwest::Client,
    auth_url: reqwest::Url,
    token_url: String,
    userinfo_url: String,
    debug_token_url: String,
}

impl std::fmt::Debug for FacebookProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FacebookProvider")
            .field("client_id", &self.cfg.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.cfg.redirect_uri)
            .field("scopes", &self.cfg.scopes)
            .field("enabled", &self.cfg.enabled)
            .field("appsecret_proof_enabled", &self.appsecret_proof_enabled())
            .field("auth_url", &self.auth_url.as_str())
            .field("token_url", &self.token_url)
            .field("userinfo_url", &self.userinfo_url)
            .field("debug_token_url", &self.debug_token_url)
            .finish()
    }
}

impl FacebookProvider {
    fn build(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: String,
        token_url: String,
        userinfo_url: String,
        debug_token_url: String,
    ) -> Result<Self, AppError> {
        let parsed_auth = parse_endpoint(&auth_url)?;
        parse_endpoint(&token_url)?;
        parse_endpoint(&userinfo_url)?;
        parse_endpoint(&debug_token_url)?;

        Ok(Self {
            cfg: cfg.clone(),
            client,
            auth_url: parsed_auth,
            token_url,
            userinfo_url,
            debug_token_url,
        })
    }

    pub fn new(cfg: &ProviderConfig, client: reqwest::Client) -> Result<Self, AppError> {
        Self::build(
            cfg,
            client,
            cfg.auth_url
                .as_deref()
                .unwrap_or(FACEBOOK_AUTH_ENDPOINT)
                .to_string(),
            cfg.token_url
                .as_deref()
                .unwrap_or(FACEBOOK_TOKEN_ENDPOINT)
                .to_string(),
            cfg.userinfo_url
                .as_deref()
                .unwrap_or(FACEBOOK_USERINFO_ENDPOINT)
                .to_string(),
            FACEBOOK_DEBUG_TOKEN_ENDPOINT.to_string(),
        )
    }

    pub fn with_endpoints(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        userinfo_url: impl Into<String>,
        debug_token_url: impl Into<String>,
    ) -> Result<Self, AppError> {
        Self::build(
            cfg,
            client,
            auth_url.into(),
            token_url.into(),
            userinfo_url.into(),
            debug_token_url.into(),
        )
    }

    fn appsecret_proof_enabled(&self) -> bool {
        self.cfg.appsecret_proof_enabled.unwrap_or(true)
    }

    async fn verify_debug_token(&self, access_token: &str) -> Result<(), AppError> {
        let mut url = parse_endpoint(&self.debug_token_url)
            .map_err(|_| AppError::OAuthTokenExchangeFailed)?;
        let app_access_token = format!("{}|{}", self.cfg.client_id, self.cfg.client_secret);
        let proof = if self.appsecret_proof_enabled() {
            Some(
                compute_appsecret_proof(&app_access_token, &self.cfg.client_secret)
                    .map_err(|_| AppError::OAuthTokenExchangeFailed)?,
            )
        } else {
            None
        };

        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("input_token", access_token);
            pairs.append_pair("access_token", &app_access_token);
            if let Some(ref proof) = proof {
                pairs.append_pair("appsecret_proof", proof);
            }
        }

        let debug: DebugTokenResponse =
            get_json_limited(&self.client, url.as_str(), "application/json", None)
                .await
                .map_err(|_| AppError::OAuthTokenExchangeFailed)?;

        if !debug.data.is_valid {
            return Err(AppError::OAuthTokenExchangeFailed);
        }

        let app_id = match debug.data.app_id {
            Some(serde_json::Value::String(s)) => s,
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => return Err(AppError::OAuthTokenExchangeFailed),
        };

        if app_id
            .as_bytes()
            .ct_eq(self.cfg.client_id.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(AppError::OAuthTokenExchangeFailed);
        }

        Ok(())
    }
}

#[async_trait]
impl OAuthProvider for FacebookProvider {
    fn id(&self) -> &'static str {
        ID
    }

    fn auth_url(&self, state: &str, code_challenge: &str) -> String {
        let scope = scopes_or_default(&self.cfg.scopes, DEFAULT_SCOPES);

        let params = [
            ("client_id", self.cfg.client_id.as_str()),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
            ("state", state),
            ("response_type", "code"),
            ("scope", scope.as_str()),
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

        let tokens = post_token_form(&self.client, &self.token_url, &params).await?;
        if tokens.access_token.is_empty() {
            return Err(AppError::OAuthTokenExchangeFailed);
        }

        self.verify_debug_token(&tokens.access_token).await?;
        Ok(tokens)
    }

    async fn fetch_user_info(&self, tokens: &TokenResponse) -> Result<UserInfo, AppError> {
        if tokens.access_token.is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        let mut url = parse_endpoint(&self.userinfo_url)?;
        let proof = if self.appsecret_proof_enabled() {
            Some(compute_appsecret_proof(
                &tokens.access_token,
                &self.cfg.client_secret,
            )?)
        } else {
            None
        };

        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("fields", "id,name,email,picture");
            if let Some(ref proof) = proof {
                pairs.append_pair("appsecret_proof", proof);
            }
        }

        let profile: FacebookProfile = get_json_limited(
            &self.client,
            url.as_str(),
            "application/json",
            Some(&tokens.access_token),
        )
        .await?;

        if profile.id.trim().is_empty() {
            return Err(AppError::OAuthProviderError);
        }

        let email = profile.email.filter(|e| !e.trim().is_empty());
        // Graph /me publishes no email-verification assertion, so the flag
        // stays false: the service trusts the Facebook identity proven by
        // token exchange, never this email.
        let email_verified = false;
        let name = profile.name.filter(|n| !n.trim().is_empty());
        let avatar_url = profile
            .picture
            .and_then(|p| p.data)
            .and_then(|d| d.url)
            .filter(|u| !u.trim().is_empty());

        Ok(UserInfo {
            provider_id: ID.to_string(),
            provider_user_id: profile.id,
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

    fn test_cfg() -> ProviderConfig {
        ProviderConfig {
            client_id: "fb_app_123".to_string(),
            client_secret: format!("fb_secret_{}", uuid::Uuid::new_v4()),
            redirect_uri: "https://app.example.com/oauth/facebook/callback".to_string(),
            scopes: vec![],
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn hmac_appsecret_proof_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 2 (key: "Jefe")
        let jefe_key = String::from_utf8(vec![0x4a, 0x65, 0x66, 0x65]).unwrap();
        let proof = compute_appsecret_proof("what do ya want for nothing?", &jefe_key).unwrap();
        assert_eq!(
            proof,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 1
        let key = "\x0b".repeat(20);
        let proof1 = compute_appsecret_proof("Hi There", &key).unwrap();
        assert_eq!(
            proof1,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hmac_appsecret_proof_rejects_empty_inputs() {
        let secret = uuid::Uuid::new_v4().to_string();
        let empty_secret = String::new();
        assert!(matches!(
            compute_appsecret_proof("", &secret),
            Err(AppError::OAuthProviderError)
        ));
        assert!(matches!(
            compute_appsecret_proof("token", &empty_secret),
            Err(AppError::OAuthProviderError)
        ));
    }

    #[test]
    fn constructor_rejects_malformed_endpoints() {
        let cfg = test_cfg();
        let client = reqwest::Client::new();

        assert!(matches!(
            FacebookProvider::with_endpoints(
                &cfg,
                client.clone(),
                "not-a-url",
                FACEBOOK_TOKEN_ENDPOINT,
                FACEBOOK_USERINFO_ENDPOINT,
                FACEBOOK_DEBUG_TOKEN_ENDPOINT,
            ),
            Err(AppError::OAuthProviderError)
        ));

        assert!(matches!(
            FacebookProvider::with_endpoints(
                &cfg,
                client.clone(),
                FACEBOOK_AUTH_ENDPOINT,
                "not-a-url",
                FACEBOOK_USERINFO_ENDPOINT,
                FACEBOOK_DEBUG_TOKEN_ENDPOINT,
            ),
            Err(AppError::OAuthProviderError)
        ));

        assert!(matches!(
            FacebookProvider::with_endpoints(
                &cfg,
                client.clone(),
                FACEBOOK_AUTH_ENDPOINT,
                FACEBOOK_TOKEN_ENDPOINT,
                "not-a-url",
                FACEBOOK_DEBUG_TOKEN_ENDPOINT,
            ),
            Err(AppError::OAuthProviderError)
        ));

        assert!(matches!(
            FacebookProvider::with_endpoints(
                &cfg,
                client,
                FACEBOOK_AUTH_ENDPOINT,
                FACEBOOK_TOKEN_ENDPOINT,
                FACEBOOK_USERINFO_ENDPOINT,
                "not-a-url",
            ),
            Err(AppError::OAuthProviderError)
        ));
    }

    #[test]
    fn debug_redacts_client_secret() {
        let cfg = test_cfg();
        let provider = FacebookProvider::new(&cfg, reqwest::Client::new()).unwrap();
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains(&cfg.client_secret));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains(&cfg.client_id));
    }

    #[test]
    fn endpoints_pinned_to_v19() {
        assert!(FACEBOOK_AUTH_ENDPOINT.contains("/v19.0/"));
        assert!(FACEBOOK_TOKEN_ENDPOINT.contains("/v19.0/"));
        assert!(FACEBOOK_USERINFO_ENDPOINT.contains("/v19.0/"));
        assert!(FACEBOOK_DEBUG_TOKEN_ENDPOINT.contains("/v19.0/"));
    }

    #[test]
    fn auth_url_uses_default_scopes_and_pkce() {
        let provider = FacebookProvider::new(&test_cfg(), reqwest::Client::new()).unwrap();
        let url_str = provider.auth_url("state+with spaces&special=1", "challenge_abc");
        let parsed = reqwest::Url::parse(&url_str).unwrap();

        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some("www.facebook.com"));
        assert_eq!(parsed.path(), "/v19.0/dialog/oauth");

        let params: std::collections::HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        assert_eq!(
            params.get("client_id").map(String::as_str),
            Some("fb_app_123")
        );
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("https://app.example.com/oauth/facebook/callback")
        );
        assert_eq!(
            params.get("state").map(String::as_str),
            Some("state+with spaces&special=1")
        );
        assert_eq!(
            params.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some("email public_profile")
        );
        assert_eq!(
            params.get("code_challenge").map(String::as_str),
            Some("challenge_abc")
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );

        assert_eq!(
            provider.get_authorization_url("state+with spaces&special=1", "challenge_abc"),
            url_str
        );
    }

    #[test]
    fn auth_url_uses_custom_scopes() {
        let mut cfg = test_cfg();
        cfg.scopes = vec!["email".to_string(), "user_birthday".to_string()];
        let provider = FacebookProvider::new(&cfg, reqwest::Client::new()).unwrap();
        let parsed = reqwest::Url::parse(&provider.auth_url("s1", "c1")).unwrap();

        let scope = parsed
            .query_pairs()
            .find(|(k, _)| k == "scope")
            .map(|(_, v)| v.into_owned());
        assert_eq!(scope.as_deref(), Some("email user_birthday"));
    }

    #[tokio::test]
    async fn exchange_code_succeeds_with_valid_debug_token() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let cfg = test_cfg();
        let app_access_token = format!("{}|{}", cfg.client_id, cfg.client_secret);
        let expected_proof =
            compute_appsecret_proof(&app_access_token, &cfg.client_secret).unwrap();

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_123",
                "token_type": "bearer",
                "expires_in": 5183944
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .and(query_param("input_token", "fb_tok_123"))
            .and(query_param("access_token", app_access_token.as_str()))
            .and(query_param("appsecret_proof", expected_proof.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "app_id": "fb_app_123",
                    "is_valid": true
                }
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let tokens = provider
            .exchange_code("auth_code_1", "verifier_1")
            .await
            .unwrap();
        assert_eq!(tokens.access_token, "fb_tok_123");
    }

    #[tokio::test]
    async fn exchange_code_accepts_numeric_app_id_in_debug_token() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let mut cfg = test_cfg();
        cfg.client_id = "1234567890".to_string();

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_num"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "app_id": 1234567890u64,
                    "is_valid": true
                }
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let tokens = provider
            .exchange_code("auth_code_num", "verifier_num")
            .await
            .unwrap();
        assert_eq!(tokens.access_token, "fb_tok_num");
    }

    #[tokio::test]
    async fn exchange_code_rejects_invalid_debug_token() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_revoked"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "app_id": "fb_app_123",
                    "is_valid": false
                }
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let err = provider
            .exchange_code("code", "verifier")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthTokenExchangeFailed));
    }

    #[tokio::test]
    async fn exchange_code_rejects_app_id_substitution() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_other_app"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "app_id": "attacker_app_999",
                    "is_valid": true
                }
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let err = provider
            .exchange_code("code", "verifier")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthTokenExchangeFailed));
    }

    #[tokio::test]
    async fn exchange_code_rejects_debug_token_http_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_err"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let err = provider
            .exchange_code("code", "verifier")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::OAuthTokenExchangeFailed));
    }

    fn token_with(access_token: &str) -> TokenResponse {
        TokenResponse {
            access_token: access_token.to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: None,
            raw: std::collections::HashMap::new(),
        }
    }

    #[tokio::test]
    async fn fetch_user_info_returns_unverified_profile_and_avatar() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let cfg = test_cfg();
        let expected_proof = compute_appsecret_proof("fb_tok_user", &cfg.client_secret).unwrap();

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .and(header("authorization", "Bearer fb_tok_user"))
            .and(query_param("fields", "id,name,email,picture"))
            .and(query_param("appsecret_proof", expected_proof.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "102243214567890",
                "name": "Ada Lovelace",
                "email": "ada@example.com",
                "picture": {
                    "data": {
                        "url": "https://graph.facebook.com/avatar.jpg"
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let info = provider
            .fetch_user_info(&token_with("fb_tok_user"))
            .await
            .unwrap();
        assert_eq!(info.provider_id, "facebook");
        assert_eq!(info.provider_user_id, "102243214567890");
        assert_eq!(info.email.as_deref(), Some("ada@example.com"));
        assert!(!info.email_verified);
        assert_eq!(info.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(
            info.avatar_url.as_deref(),
            Some("https://graph.facebook.com/avatar.jpg")
        );
    }

    #[tokio::test]
    async fn fetch_user_info_ignores_spurious_verified_fields() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "102243214567890",
                "name": "Ada Lovelace",
                "email": "ada@example.com",
                "email_verified": true,
                "verified": true
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let info = provider
            .get_user_info(&token_with("fb_tok_spoofed"))
            .await
            .unwrap();
        assert_eq!(info.email.as_deref(), Some("ada@example.com"));
        assert!(!info.email_verified);
    }

    #[tokio::test]
    async fn fetch_user_info_sets_none_when_email_absent_or_blank() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "102243214567890",
                "name": "Phone Only",
                "email": "   "
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let info = provider
            .get_user_info(&token_with("fb_tok_no_email"))
            .await
            .unwrap();
        assert_eq!(info.email, None);
        assert!(!info.email_verified);
    }

    #[tokio::test]
    async fn fetch_user_info_rejects_empty_id_and_empty_token() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "  ",
                "email": "ada@example.com"
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let empty_tok_err = provider.fetch_user_info(&token_with("")).await.unwrap_err();
        assert!(matches!(empty_tok_err, AppError::OAuthProviderError));

        let empty_id_err = provider
            .fetch_user_info(&token_with("fb_tok"))
            .await
            .unwrap_err();
        assert!(matches!(empty_id_err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn appsecret_proof_disabled_omits_query_param_on_debug_and_me() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let mut cfg = test_cfg();
        cfg.appsecret_proof_enabled = Some(false);

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fb_tok_no_proof"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/debug_token"))
            .and(|req: &Request| !req.url.query_pairs().any(|(k, _)| k == "appsecret_proof"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "app_id": "fb_app_123",
                    "is_valid": true
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .and(|req: &Request| !req.url.query_pairs().any(|(k, _)| k == "appsecret_proof"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "fb_user_1",
                "email": "user@example.com"
            })))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let tokens = provider.exchange_code("c1", "v1").await.unwrap();
        let info = provider.fetch_user_info(&tokens).await.unwrap();
        assert_eq!(info.provider_user_id, "fb_user_1");
        assert_eq!(info.avatar_url, None);
    }

    #[tokio::test]
    async fn handles_http_errors_malformed_json_and_body_limit() {
        use crate::oauth::provider::OAUTH_BODY_LIMIT;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v19.0/oauth/access_token"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{not-json"))
            .mount(&server)
            .await;

        let provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", server.uri()),
            format!("{}/v19.0/oauth/access_token", server.uri()),
            format!("{}/v19.0/me", server.uri()),
            format!("{}/v19.0/debug_token", server.uri()),
        )
        .unwrap();

        let token_err = provider.exchange_code("c", "v").await.unwrap_err();
        assert!(matches!(token_err, AppError::OAuthProviderError));

        let json_err = provider
            .fetch_user_info(&token_with("tok"))
            .await
            .unwrap_err();
        assert!(matches!(json_err, AppError::OAuthProviderError));

        // Oversized response body exceeding OAUTH_BODY_LIMIT
        let big_server = MockServer::start().await;
        let oversized = "x".repeat(OAUTH_BODY_LIMIT + 64);
        Mock::given(method("GET"))
            .and(path("/v19.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_string(oversized))
            .mount(&big_server)
            .await;

        let big_provider = FacebookProvider::with_endpoints(
            &test_cfg(),
            reqwest::Client::new(),
            format!("{}/v19.0/dialog/oauth", big_server.uri()),
            format!("{}/v19.0/oauth/access_token", big_server.uri()),
            format!("{}/v19.0/me", big_server.uri()),
            format!("{}/v19.0/debug_token", big_server.uri()),
        )
        .unwrap();

        let limit_err = big_provider
            .fetch_user_info(&token_with("tok"))
            .await
            .unwrap_err();
        assert!(matches!(limit_err, AppError::OAuthProviderError));
    }
}
