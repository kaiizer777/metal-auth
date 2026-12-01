use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::config::ProviderConfig;
use crate::error::AppError;
use crate::oauth::provider::{
    OAuthProvider, TokenResponse, UserInfo, authorize_url, parse_endpoint, scopes_or_default,
};

pub const FACEBOOK_AUTH_ENDPOINT: &str = "https://www.facebook.com/v19.0/dialog/oauth";
pub const FACEBOOK_TOKEN_ENDPOINT: &str = "https://graph.facebook.com/v19.0/oauth/access_token";
pub const FACEBOOK_USERINFO_ENDPOINT: &str = "https://graph.facebook.com/v19.0/me";
pub const FACEBOOK_DEBUG_TOKEN_ENDPOINT: &str = "https://graph.facebook.com/v19.0/debug_token";

const ID: &str = "facebook";
const DEFAULT_SCOPES: &[&str] = &["email", "public_profile"];

type HmacSha256 = Hmac<Sha256>;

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
        _code: &str,
        _code_verifier: &str,
    ) -> Result<TokenResponse, AppError> {
        Err(AppError::OAuthProviderError)
    }

    async fn fetch_user_info(&self, _tokens: &TokenResponse) -> Result<UserInfo, AppError> {
        Err(AppError::OAuthProviderError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> ProviderConfig {
        ProviderConfig {
            client_id: "fb_app_123".to_string(),
            client_secret: "fb_secret_456".to_string(),
            redirect_uri: "https://app.example.com/oauth/facebook/callback".to_string(),
            scopes: vec![],
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn hmac_appsecret_proof_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 2
        let proof = compute_appsecret_proof("what do ya want for nothing?", "Jefe").unwrap();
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
        assert!(matches!(
            compute_appsecret_proof("", "secret"),
            Err(AppError::OAuthProviderError)
        ));
        assert!(matches!(
            compute_appsecret_proof("token", ""),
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
        let provider = FacebookProvider::new(&test_cfg(), reqwest::Client::new()).unwrap();
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains("fb_secret_456"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("fb_app_123"));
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
}
