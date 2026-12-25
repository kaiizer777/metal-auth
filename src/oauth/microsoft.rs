use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell, RwLock};

use crate::config::ProviderConfig;
use crate::error::AppError;
use crate::oauth::provider::{
    OAuthProvider, TokenResponse, UserInfo, authorize_url, get_json_limited, parse_endpoint,
    post_token_form, read_json_limited, scopes_or_default, token_exchange_params,
};

// --- Microsoft Entra ID (Azure AD) OIDC / OAuth2 endpoints ---

pub const MS_DISCOVERY_TEMPLATE: &str =
    "https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration";
pub const MS_AUTH_TEMPLATE: &str =
    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize";
pub const MS_TOKEN_TEMPLATE: &str = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token";
pub const MS_JWKS_TEMPLATE: &str = "https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys";

/// Personal Microsoft account tenant GUID — excluded from organizations mode.
pub const CONSUMER_TENANT_GUID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

pub const JWKS_TTL: Duration = Duration::from_secs(86400); // 24 hours
pub const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(300); // 5 minutes
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

const ID: &str = "microsoft";
const DEFAULT_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];

// --- OIDC discovery document (partial) ---

#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    issuer: Option<String>,
}

#[derive(Debug, Clone)]
struct DiscoveredOidc {
    token_url: String,
    jwks_url: String,
    tenant_guid: Option<String>,
}

fn extract_tenant_guid_from_issuer(issuer: Option<&str>) -> Option<String> {
    let iss = issuer?.trim();
    let rest = iss.strip_prefix("https://login.microsoftonline.com/")?;
    let seg = rest.split('/').next()?.trim();
    if seg.is_empty() || seg.eq_ignore_ascii_case("{tenantid}") {
        return None;
    }
    Some(seg.to_string())
}

fn is_domain_alias_tenant(tenant: &str) -> bool {
    !matches!(tenant, "common" | "organizations" | "consumers")
        && uuid::Uuid::parse_str(tenant).is_err()
}

// --- JWKS types ---

#[derive(Debug, Deserialize)]
struct JwksResponse {
    #[serde(default)]
    keys: Vec<JwksKey>,
}

#[derive(Debug, Deserialize)]
struct JwksKey {
    // Non-RSA keys omit `n`/`e`; tolerating them avoids rejecting the whole document.
    #[serde(default)]
    kty: String,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

// --- In-memory JWKS cache ---

#[derive(Debug, Default)]
struct JwksCache {
    keys: HashMap<String, (String, String)>,
    expires_at: Option<Instant>,
    last_refreshed_at: Option<Instant>,
}

impl JwksCache {
    fn is_fresh(&self) -> bool {
        self.expires_at.is_some_and(|at| Instant::now() < at)
    }

    fn refresh_cooled_down(&self) -> bool {
        self.last_refreshed_at
            .is_some_and(|at| at.elapsed() < JWKS_REFRESH_COOLDOWN)
    }
}

// --- Microsoft ID-token claims ---

#[derive(Debug, Deserialize)]
struct MicrosoftClaims {
    sub: String,
    #[serde(default)]
    tid: Option<String>,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// xms_edov: "1" means the email domain ownership is verified by Microsoft.
    #[serde(default)]
    xms_edov: Option<serde_json::Value>,
    #[serde(default)]
    email_verified: Option<bool>,
}

// --- Provider struct ---

#[derive(Clone, Debug)]
pub struct MicrosoftProvider {
    cfg: ProviderConfig,
    client: reqwest::Client,
    /// Resolved tenant slug: "common", "organizations", "consumers", or a GUID/domain.
    tenant: String,
    auth_url: reqwest::Url,
    token_url: String,
    jwks_url: String,
    token_url_overridden: bool,
    jwks_url_overridden: bool,
    discovery_url: String,
    discovered: Arc<OnceCell<DiscoveredOidc>>,
    cache: Arc<RwLock<JwksCache>>,
    refresh_lock: Arc<Mutex<()>>,
}

/// Normalizes a tenant string: trims whitespace and trailing slashes; returns "common" on empty.
fn normalize_tenant(raw: Option<&str>) -> String {
    let t = raw.unwrap_or("").trim().trim_end_matches('/');
    if t.is_empty() || t.eq_ignore_ascii_case("common") {
        "common".to_string()
    } else if t.eq_ignore_ascii_case("organizations") {
        "organizations".to_string()
    } else if t.eq_ignore_ascii_case("consumers") {
        "consumers".to_string()
    } else {
        t.to_string()
    }
}

struct EndpointSet {
    auth_url: String,
    token_url: String,
    jwks_url: String,
    token_url_overridden: bool,
    jwks_url_overridden: bool,
}

impl MicrosoftProvider {
    fn build(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        tenant: String,
        endpoints: EndpointSet,
    ) -> Result<Self, AppError> {
        let discovery_url = MS_DISCOVERY_TEMPLATE.replace("{tenant}", &tenant);
        Ok(Self {
            cfg: cfg.clone(),
            client,
            tenant,
            auth_url: parse_endpoint(&endpoints.auth_url)?,
            token_url: endpoints.token_url,
            jwks_url: endpoints.jwks_url,
            token_url_overridden: endpoints.token_url_overridden,
            jwks_url_overridden: endpoints.jwks_url_overridden,
            discovery_url,
            discovered: Arc::new(OnceCell::new()),
            cache: Arc::new(RwLock::new(JwksCache::default())),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    fn static_endpoints(tenant: &str) -> (String, String, String) {
        (
            MS_AUTH_TEMPLATE.replace("{tenant}", tenant),
            MS_TOKEN_TEMPLATE.replace("{tenant}", tenant),
            MS_JWKS_TEMPLATE.replace("{tenant}", tenant),
        )
    }

    /// Fetches and validates the OIDC discovery document with a 5-second timeout.
    async fn fetch_oidc_discovery(
        client: &reqwest::Client,
        discovery_url: &str,
    ) -> Option<OidcDiscovery> {
        let discovery_client = reqwest::Client::builder()
            .timeout(DISCOVERY_TIMEOUT)
            .build()
            .unwrap_or_else(|_| client.clone());

        let resp = discovery_client
            .get(discovery_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let doc = read_json_limited::<OidcDiscovery>(resp).await.ok()?;
        if doc.authorization_endpoint.trim().is_empty()
            || doc.token_endpoint.trim().is_empty()
            || doc.jwks_uri.trim().is_empty()
        {
            return None;
        }
        Some(doc)
    }

    #[cfg(test)]
    async fn discover_endpoints_from_url(
        client: &reqwest::Client,
        discovery_url: &str,
        tenant: &str,
    ) -> (String, String, String) {
        match Self::fetch_oidc_discovery(client, discovery_url).await {
            Some(doc) => (doc.authorization_endpoint, doc.token_endpoint, doc.jwks_uri),
            None => Self::static_endpoints(tenant),
        }
    }

    /// Performs OIDC discovery with a 5-second timeout, returning static fallback endpoints on any failure.
    #[cfg(test)]
    async fn discover_endpoints(
        client: &reqwest::Client,
        tenant: &str,
    ) -> (String, String, String) {
        let discovery_url = MS_DISCOVERY_TEMPLATE.replace("{tenant}", tenant);
        Self::discover_endpoints_from_url(client, &discovery_url, tenant).await
    }

    async fn ensure_discovered(&self) -> Option<&DiscoveredOidc> {
        if self.token_url_overridden
            && self.jwks_url_overridden
            && !is_domain_alias_tenant(&self.tenant)
        {
            return None;
        }
        self.discovered
            .get_or_try_init(|| async {
                let doc = Self::fetch_oidc_discovery(&self.client, &self.discovery_url)
                    .await
                    .ok_or(())?;
                let tenant_guid = extract_tenant_guid_from_issuer(doc.issuer.as_deref());
                // Domain-alias tenants require a resolved GUID to validate `tid`; retry if missing.
                if is_domain_alias_tenant(&self.tenant) && tenant_guid.is_none() {
                    return Err(());
                }
                Ok(DiscoveredOidc {
                    token_url: doc.token_endpoint,
                    jwks_url: doc.jwks_uri,
                    tenant_guid,
                })
            })
            .await
            .ok()
    }

    async fn effective_token_url(&self) -> String {
        if self.token_url_overridden {
            return self.token_url.clone();
        }
        match self.ensure_discovered().await {
            Some(d) => d.token_url.clone(),
            None => self.token_url.clone(),
        }
    }

    async fn effective_jwks_url(&self) -> String {
        if self.jwks_url_overridden {
            return self.jwks_url.clone();
        }
        match self.ensure_discovered().await {
            Some(d) => d.jwks_url.clone(),
            None => self.jwks_url.clone(),
        }
    }

    pub fn new(cfg: &ProviderConfig, client: reqwest::Client) -> Result<Self, AppError> {
        let tenant = normalize_tenant(cfg.tenant_id.as_deref());
        let (static_auth, static_token, static_jwks) = Self::static_endpoints(&tenant);

        let auth_url = cfg.auth_url.as_deref().unwrap_or(&static_auth).to_string();
        let token_url = cfg
            .token_url
            .as_deref()
            .unwrap_or(&static_token)
            .to_string();
        let jwks_override = cfg.jwks_url.as_deref().or(cfg.userinfo_url.as_deref());
        let jwks_url = jwks_override.unwrap_or(&static_jwks).to_string();

        Self::build(
            cfg,
            client,
            tenant,
            EndpointSet {
                auth_url,
                token_url,
                jwks_url,
                token_url_overridden: cfg.token_url.is_some(),
                jwks_url_overridden: jwks_override.is_some(),
            },
        )
    }

    /// Synchronous constructor with explicit endpoint overrides for testing.
    pub fn with_endpoints(
        cfg: &ProviderConfig,
        client: reqwest::Client,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        jwks_url: impl Into<String>,
    ) -> Result<Self, AppError> {
        let tenant = normalize_tenant(cfg.tenant_id.as_deref());
        Self::build(
            cfg,
            client,
            tenant,
            EndpointSet {
                auth_url: auth_url.into(),
                token_url: token_url.into(),
                jwks_url: jwks_url.into(),
                token_url_overridden: true,
                jwks_url_overridden: true,
            },
        )
    }

    // --- JWKS cache management ---

    async fn refresh_jwks(&self) -> Result<(), AppError> {
        // Record attempt before fetch so a failure also cools down (prevents stampede retries).
        {
            let mut cache = self.cache.write().await;
            if cache.refresh_cooled_down() {
                return Err(AppError::OAuthIdTokenInvalid);
            }
            cache.last_refreshed_at = Some(Instant::now());
        }

        let jwks_url = self.effective_jwks_url().await;
        let jwks: JwksResponse =
            get_json_limited(&self.client, &jwks_url, "application/json", None).await?;

        let (usable, unusable): (Vec<_>, Vec<_>) = jwks.keys.into_iter().partition(|k| {
            (k.kty.is_empty() || k.kty == "RSA")
                && !k.kid.is_empty()
                && !k.n.is_empty()
                && !k.e.is_empty()
        });

        if !unusable.is_empty() {
            tracing::debug!(
                dropped = unusable.len(),
                "microsoft jwks: ignored non-RSA keys"
            );
        }

        let keys: HashMap<String, (String, String)> =
            usable.into_iter().map(|k| (k.kid, (k.n, k.e))).collect();

        // An empty key set never replaces a warm cache.
        if keys.is_empty() {
            return Err(AppError::OAuthIdTokenInvalid);
        }

        let mut cache = self.cache.write().await;
        cache.keys = keys;
        cache.expires_at = Some(Instant::now() + JWKS_TTL);

        Ok(())
    }

    async fn get_jwks_key(&self, kid: &str) -> Result<(String, String), AppError> {
        // Fast path: fresh cache hit under read lock.
        {
            let cache = self.cache.read().await;
            if cache.is_fresh()
                && let Some(components) = cache.keys.get(kid)
            {
                return Ok(components.clone());
            }
        }

        // Slow path: single-flight serialization for refresh.
        let _flight_guard = self.refresh_lock.lock().await;

        {
            let cache = self.cache.read().await;
            if cache.is_fresh()
                && let Some(components) = cache.keys.get(kid)
            {
                return Ok(components.clone());
            }
            if cache.refresh_cooled_down() {
                return Err(AppError::OAuthIdTokenInvalid);
            }
        }

        self.refresh_jwks().await?;

        let cache = self.cache.read().await;
        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or(AppError::OAuthIdTokenInvalid)
    }

    // --- Token verification ---

    async fn verify_id_token(&self, id_token: &str) -> Result<MicrosoftClaims, AppError> {
        let header = decode_header(id_token).map_err(|_| AppError::OAuthIdTokenInvalid)?;

        if header.alg != Algorithm::RS256 {
            return Err(AppError::OAuthIdTokenInvalid);
        }

        let kid = header
            .kid
            .filter(|k| !k.trim().is_empty())
            .ok_or(AppError::OAuthIdTokenInvalid)?;
        let (n, e) = self.get_jwks_key(&kid).await?;

        let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e)
            .map_err(|_| AppError::OAuthIdTokenInvalid)?;

        let mut validation = Validation::new(Algorithm::RS256);
        // Issuer validation is performed manually post-decode for multi-tenant dynamic matching.
        validation.set_audience(&[&self.cfg.client_id]);
        validation.leeway = 60;

        let token_data = decode::<MicrosoftClaims>(id_token, &decoding_key, &validation)
            .map_err(|_| AppError::OAuthIdTokenInvalid)?;

        Ok(token_data.claims)
    }

    // --- Tenant & issuer validation ---

    fn validate_tenant(
        &self,
        claims: &MicrosoftClaims,
        resolved_tenant_guid: Option<&str>,
    ) -> Result<(), AppError> {
        let tid = claims
            .tid
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AppError::OAuthIdTokenInvalid)?;

        // Issuer must match https://login.microsoftonline.com/{tid}/v2.0
        let expected_iss = format!("https://login.microsoftonline.com/{}/v2.0", tid);
        let actual_iss = claims.iss.as_deref().unwrap_or("");
        if actual_iss != expected_iss {
            return Err(AppError::OAuthIdTokenInvalid);
        }

        // Dedicated tenant mode: reject tokens from any other tenant.
        let tenant_mode = self.tenant.as_str();
        if tenant_mode != "common" && tenant_mode != "organizations" && tenant_mode != "consumers" {
            let expected_tenant = resolved_tenant_guid.unwrap_or(tenant_mode);
            if !tid.eq_ignore_ascii_case(expected_tenant) {
                return Err(AppError::OAuthTenantInvalid);
            }
        }

        // Organizations mode: reject personal Microsoft accounts.
        if tenant_mode == "organizations" && tid.eq_ignore_ascii_case(CONSUMER_TENANT_GUID) {
            return Err(AppError::OAuthTenantInvalid);
        }

        // Consumers mode: reject organizational accounts.
        if tenant_mode == "consumers" && !tid.eq_ignore_ascii_case(CONSUMER_TENANT_GUID) {
            return Err(AppError::OAuthTenantInvalid);
        }

        // Allowed-tenants allowlist.
        if let Some(allowed) = &self.cfg.allowed_tenants {
            let consumers_listed = allowed.iter().any(|a| a.eq_ignore_ascii_case("consumers"));
            let tid_allowed = allowed.iter().any(|a| a.eq_ignore_ascii_case(tid))
                || (consumers_listed && tid.eq_ignore_ascii_case(CONSUMER_TENANT_GUID));
            if !tid_allowed {
                return Err(AppError::OAuthTenantInvalid);
            }
        }

        Ok(())
    }

    fn extract_user_info(&self, claims: MicrosoftClaims) -> Result<UserInfo, AppError> {
        let sub = claims.sub.trim().to_string();
        if sub.is_empty() {
            return Err(AppError::OAuthIdTokenInvalid);
        }

        let tid = claims.tid.as_deref().unwrap_or("").trim().to_string();

        // Resolve email: prefer `email`, fall back to `preferred_username` if it looks like an email.
        let raw_email = claims.email.filter(|e| !e.trim().is_empty()).or_else(|| {
            claims
                .preferred_username
                .filter(|u| !u.trim().is_empty() && u.contains('@'))
        });

        let email = raw_email
            .as_deref()
            .map(crate::auth::service::normalize_email);

        // nOAuth domain-ownership defense.
        let email_verified = if email.is_none() {
            false
        } else if tid.eq_ignore_ascii_case(CONSUMER_TENANT_GUID) {
            // Consumer accounts: verified if email is present.
            true
        } else {
            // Organizational: require xms_edov == true/"1"/1 or email_verified == true.
            let edov_verified = match &claims.xms_edov {
                Some(serde_json::Value::Bool(b)) => *b,
                Some(serde_json::Value::String(s)) => {
                    s.trim() == "1" || s.trim().eq_ignore_ascii_case("true")
                }
                Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
                _ => false,
            };
            edov_verified || claims.email_verified.unwrap_or(false)
        };

        Ok(UserInfo {
            provider_id: ID.to_string(),
            provider_user_id: sub,
            email,
            email_verified,
            name: claims.name,
            avatar_url: None,
        })
    }
}

#[async_trait]
impl OAuthProvider for MicrosoftProvider {
    fn id(&self) -> &'static str {
        ID
    }

    fn auth_url(&self, state: &str, code_challenge: &str) -> String {
        let scope = scopes_or_default(&self.cfg.scopes, DEFAULT_SCOPES);

        let params = [
            ("response_type", "code"),
            ("response_mode", "query"),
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

        let token_url = self.effective_token_url().await;
        let token_resp = post_token_form(&self.client, &token_url, &params).await?;

        if token_resp.id_token.is_none() {
            return Err(AppError::OAuthIdTokenInvalid);
        }

        Ok(token_resp)
    }

    async fn fetch_user_info(&self, tokens: &TokenResponse) -> Result<UserInfo, AppError> {
        let id_token = match &tokens.id_token {
            Some(tok) if !tok.trim().is_empty() => tok.as_str(),
            _ => return Err(AppError::OAuthIdTokenInvalid),
        };

        let claims = self.verify_id_token(id_token).await?;
        let resolved_guid = if is_domain_alias_tenant(&self.tenant) {
            self.ensure_discovered()
                .await
                .and_then(|d| d.tenant_guid.as_deref())
        } else {
            None
        };
        self.validate_tenant(&claims, resolved_guid)?;
        self.extract_user_info(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, Header, encode};
    use serde::Serialize;
    use std::collections::HashMap;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // RSA test key pair — same as used in apple.rs tests
    const TEST_RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC9JztAtKCKHeqw\nO/NFph+PsTY+DkJrhrvgcnbt9NleRcJ1qPNi6ADQ8y8QCEZPz+GBrKJ57dCJRhqW\nIA8rA9dbm7vlH5wRVOj5M9p3Wt7dGZmDxSPxZ35yzgMhH+Q13j245NW5CbnVRgr8\nxMt3Sdc6ObmcioBAnzzLCA0h2VWJIbbgWdzQb+IWqt+rNjzDlMNCwIowHfsNyLK5\nKPCw4XUCKXKKzsly9XGJp/L1dNVjzSROdu8RZXn/swiAgEZ3hXi564dJcrj+FXsx\nehXGhNnUYKw6QNMKG5bzb0rZuIAEVS4hpkuc6yVVYXBzD6q2HXSjn+FibXRx2wPI\nGbDUTVKJAgMBAAECggEAGNJFHECXsIgse+PiEIm0Ko7+pzYH0URk8xcSNDelLpHI\n6te42InJUaIX0urDD0YgOXwF9ioW62yfoIOkeeiPIh5VkcOMH1odGFaNnIv4Ittx\nIbGE/fCuzzHphzdAIzF+t/yPbzCviiUe2/yXFphB/goFKV2jZtd+isYLsx1p9AyW\nwSXlWpRC0ont8exXVy57QwKamIUJ9Avqkg/OM+BDCJm+YjH/aDXDJ3MbWkQ1HjNx\n7JeZzPO9ILoRoGeZ3KtsNV9DOtpHmKqxOqPcGkphRcL+KXtRXkDfJGj3haRtJXEA\nlJb0kzFfUimSSyja2fxLWg7TwKz+HlB/YfOXkaf8YQKBgQDj2jiGJyD7nnf2/TZ2\nR1BnkjwwYkQrG/HJ0KlGg8jfxS8UahHHeZqSMOU0Bb4Z5jP7TNwyqNMTC2zx35vP\nXZQyyBcZM/yVbQX+/3BsxIv6q2klz/+HiI88hT9nHOURKXdcSA3yYu5y9ZQU96Ib\nwJRe8bxu12S/7dxAQYMht4XiSwKBgQDUhSiG/VLJsLwQGJ4ZurlzOI7mc5tYmr5s\nLurR1fuP+TREDa0BMaPhkq4us7c6G/G+jomjRK+hpEhmVOOu799i+VjRUza4jeWE\nIitGeRZLgmFhXsfCSniqSb+b3GGE8kJfnVwQh66DHgyR4BE4MRiGJVI/W58+xrcm\n/sKR0Fl5+wKBgB8E5FEPHqRirH5JdpKfnsia1erYVeNwiHgrGgBpjH06QPCMiCMZ\n4PsqAOoWJg0sk8MQcaHL7gBXu9spz/JpEPXg25QoyagmEXznlYyZLV1Q3J2zNVxk\nMOvSUBFfk6fEd2VuwcdPxJqN6Dz6gW05yHkse7SzShn+7c8pnAqJC4cFAoGAFqxe\nNoiwXHROnCkENRqGzpQqKswKttlLl58pzllWDXY47UnIO2hgY6CSlMj3s2tnzzzF\n0nVxh31PfBtybyeIXbbckvidzfLVmdNLaqlgh43RdeH2zfPEC+byWl6YyOZPzoOr\nXtga9kIudSHCtIwIYcd5jujnhHsO70oe2A+yfCECgYBSZcbi2qrjyHTahqqWQkx1\nZPvNNEfsMUT+61vwCTCKvtYoFurP1qHMwwGNQU1jb0z66beBq2JzsMs25EopkAJ4\nzzllk6vQJkvzYkPDb9ntLDK7fpM3MeuDlq79VsJKpPhK/GxUDZiXRKnVOx13RXG5\nqaFHQWXrR+Tne43oPjXUXw==\n-----END PRIVATE KEY-----";
    const TEST_RSA_N: &str = "vSc7QLSgih3qsDvzRaYfj7E2Pg5Ca4a74HJ27fTZXkXCdajzYugA0PMvEAhGT8_hgayiee3QiUYaliAPKwPXW5u75R-cEVTo-TPad1re3RmZg8Uj8Wd-cs4DIR_kNd49uOTVuQm51UYK_MTLd0nXOjm5nIqAQJ88ywgNIdlViSG24Fnc0G_iFqrfqzY8w5TDQsCKMB37DciyuSjwsOF1Ailyis7JcvVxiafy9XTVY80kTnbvEWV5_7MIgIBGd4V4ueuHSXK4_hV7MXoVxoTZ1GCsOkDTChuW829K2biABFUuIaZLnOslVWFwcw-qth10o5_hYm10cdsDyBmw1E1SiQ";
    const TEST_RSA_E: &str = "AQAB";

    // Tenant GUID used in tests to simulate an organizational account
    const TEST_TENANT_GUID: &str = "aaaabbbb-cccc-dddd-eeee-ffffaaaabbbb";

    fn test_ms_config() -> ProviderConfig {
        ProviderConfig {
            client_id: "ms-client-id".to_string(),
            client_secret: "ms-client-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/microsoft/callback".to_string(),
            scopes: vec![],
            enabled: true,
            tenant_id: Some(TEST_TENANT_GUID.to_string()),
            ..Default::default()
        }
    }

    fn test_ms_config_common() -> ProviderConfig {
        ProviderConfig {
            client_id: "ms-client-id".to_string(),
            client_secret: "ms-client-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/microsoft/callback".to_string(),
            scopes: vec![],
            enabled: true,
            tenant_id: None,
            ..Default::default()
        }
    }

    fn test_ms_config_organizations() -> ProviderConfig {
        ProviderConfig {
            client_id: "ms-client-id".to_string(),
            client_secret: "ms-client-secret".to_string(),
            redirect_uri: "https://app.example.com/auth/microsoft/callback".to_string(),
            scopes: vec![],
            enabled: true,
            tenant_id: Some("organizations".to_string()),
            ..Default::default()
        }
    }

    #[derive(Debug, Serialize)]
    struct MockClaims {
        iss: String,
        aud: String,
        exp: i64,
        iat: i64,
        sub: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        tid: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        preferred_username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        xms_edov: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email_verified: Option<bool>,
    }

    fn mint_id_token(kid: &str, claims: &MockClaims) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        encode(&header, claims, &key).unwrap()
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn valid_claims(tenant: &str) -> MockClaims {
        MockClaims {
            iss: format!("https://login.microsoftonline.com/{}/v2.0", tenant),
            aud: "ms-client-id".to_string(),
            exp: now() + 3600,
            iat: now(),
            sub: "sub-abc123".to_string(),
            tid: Some(tenant.to_string()),
            email: Some("User@Example.com".to_string()),
            preferred_username: None,
            name: Some("Test User".to_string()),
            xms_edov: Some(serde_json::Value::String("1".to_string())),
            email_verified: None,
        }
    }

    fn jwks_body() -> serde_json::Value {
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "kid-1",
                "use": "sig",
                "alg": "RS256",
                "n": TEST_RSA_N,
                "e": TEST_RSA_E
            }]
        })
    }

    // ── Milestone 1: auth_url parameters ─────────────────────────────────────

    #[test]
    fn auth_url_parameters() {
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
            "https://login.microsoftonline.com/tenant/discovery/v2.0/keys",
        )
        .unwrap();

        let url_str = p.auth_url("state123", "challenge_abc");
        let url = reqwest::Url::parse(&url_str).expect("valid url");

        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("response_type").map(|s| s.as_str()), Some("code"));
        assert_eq!(q.get("response_mode").map(|s| s.as_str()), Some("query"));
        assert_eq!(q.get("client_id").map(|s| s.as_str()), Some("ms-client-id"));
        assert_eq!(
            q.get("redirect_uri").map(|s| s.as_str()),
            Some("https://app.example.com/auth/microsoft/callback")
        );
        assert_eq!(
            q.get("scope").map(|s| s.as_str()),
            Some("openid profile email offline_access")
        );
        assert_eq!(q.get("state").map(|s| s.as_str()), Some("state123"));
        assert_eq!(
            q.get("code_challenge").map(|s| s.as_str()),
            Some("challenge_abc")
        );
        assert_eq!(
            q.get("code_challenge_method").map(|s| s.as_str()),
            Some("S256")
        );
    }

    #[test]
    fn custom_scopes_override_defaults() {
        let mut cfg = test_ms_config();
        cfg.scopes = vec!["openid".to_string(), "email".to_string()];
        let p = MicrosoftProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();

        let url = reqwest::Url::parse(&p.auth_url("s", "c")).unwrap();
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("scope").map(|s| s.as_str()), Some("openid email"));
    }

    #[test]
    fn tenant_normalization() {
        // empty → common
        assert_eq!(normalize_tenant(None), "common");
        assert_eq!(normalize_tenant(Some("")), "common");
        assert_eq!(normalize_tenant(Some("  ")), "common");
        // trailing slash stripped
        assert_eq!(
            normalize_tenant(Some("contoso.onmicrosoft.com/")),
            "contoso.onmicrosoft.com"
        );
        assert_eq!(normalize_tenant(Some("organizations")), "organizations");
    }

    #[test]
    fn rejects_malformed_auth_endpoint() {
        let err = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "not-a-url",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap_err();
        assert!(matches!(err, AppError::OAuthProviderError));
    }

    #[tokio::test]
    async fn oidc_discovery_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/tenant/v2.0/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "authorization_endpoint": format!("{}/auth", server.uri()),
                "token_endpoint": format!("{}/token", server.uri()),
                "jwks_uri": format!("{}/keys", server.uri()),
                "issuer": "https://login.microsoftonline.com/tenant/v2.0"
            })))
            .mount(&server)
            .await;

        let discovery_url = format!(
            "{}/tenant/v2.0/.well-known/openid-configuration",
            server.uri()
        );
        let (auth, token, jwks) = MicrosoftProvider::discover_endpoints_from_url(
            &reqwest::Client::new(),
            &discovery_url,
            "tenant",
        )
        .await;
        assert_eq!(auth, format!("{}/auth", server.uri()));
        assert_eq!(token, format!("{}/token", server.uri()));
        assert_eq!(jwks, format!("{}/keys", server.uri()));
    }

    #[tokio::test]
    async fn discovery_http_error_falls_back_to_static() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/tenant/v2.0/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let discovery_url = format!(
            "{}/tenant/v2.0/.well-known/openid-configuration",
            server.uri()
        );
        let (auth, token, jwks) = MicrosoftProvider::discover_endpoints_from_url(
            &reqwest::Client::new(),
            &discovery_url,
            "contoso",
        )
        .await;
        assert_eq!(
            auth,
            "https://login.microsoftonline.com/contoso/oauth2/v2.0/authorize"
        );
        assert_eq!(
            token,
            "https://login.microsoftonline.com/contoso/oauth2/v2.0/token"
        );
        assert_eq!(
            jwks,
            "https://login.microsoftonline.com/contoso/discovery/v2.0/keys"
        );
    }

    #[tokio::test]
    async fn discovery_failure_falls_back_to_static() {
        // No server running → connection refused → static fallback.
        let (auth, token, jwks) =
            MicrosoftProvider::discover_endpoints(&reqwest::Client::new(), "contoso").await;
        assert_eq!(
            auth,
            "https://login.microsoftonline.com/contoso/oauth2/v2.0/authorize"
        );
        assert_eq!(
            token,
            "https://login.microsoftonline.com/contoso/oauth2/v2.0/token"
        );
        assert_eq!(
            jwks,
            "https://login.microsoftonline.com/contoso/discovery/v2.0/keys"
        );
    }

    // ── Milestone 2: JWKS cache + RS256 verification ─────────────────────────

    #[tokio::test]
    async fn valid_rs256_token_verified() {
        let server = MockServer::start().await;

        let claims = valid_claims(TEST_TENANT_GUID);
        let id_token = mint_id_token("kid-1", &claims);

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at-123",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": id_token
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            format!("{}/token", server.uri()),
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let tok = p.exchange_code("code", "verifier").await.unwrap();
        let user = p.fetch_user_info(&tok).await.unwrap();

        assert_eq!(user.provider_id, "microsoft");
        assert_eq!(user.provider_user_id, "sub-abc123");
        assert_eq!(user.email.as_deref(), Some("user@example.com")); // normalized lowercase
        assert!(user.email_verified);
        assert_eq!(user.name.as_deref(), Some("Test User"));
    }

    #[tokio::test]
    async fn jwks_cache_hit_no_refetch() {
        let server = MockServer::start().await;

        let claims = valid_claims(TEST_TENANT_GUID);
        let id_token = mint_id_token("kid-1", &claims);

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .expect(1) // must fetch exactly once
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(id_token.clone()),
            raw: HashMap::new(),
        };

        p.fetch_user_info(&tok).await.unwrap();
        p.fetch_user_info(&tok).await.unwrap(); // second call: cache hit, no re-fetch

        server.verify().await; // asserts exactly 1 JWKS call
    }

    #[tokio::test]
    async fn unknown_kid_triggers_refresh_then_cooldown() {
        let server = MockServer::start().await;

        // JWKS serves kid-2, token uses kid-1 → refresh, still not found.
        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{ "kty": "RSA", "kid": "kid-2", "n": TEST_RSA_N, "e": TEST_RSA_E }]
            })))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // kid-1 unknown → refresh → still not found
        let err = p.get_jwks_key("kid-1").await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));

        // Immediately requesting again: cooldown blocks re-fetch
        let err2 = p.get_jwks_key("kid-1").await.unwrap_err();
        assert!(matches!(err2, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_tampered_signature() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut tampered = mint_id_token("kid-1", &valid_claims(TEST_TENANT_GUID));
        tampered.push('X');

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(tampered),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_expired_token() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut expired = valid_claims(TEST_TENANT_GUID);
        expired.exp = now() - 3600;
        expired.iat = now() - 7200;

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &expired)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_wrong_audience() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut bad_aud = valid_claims(TEST_TENANT_GUID);
        bad_aud.aud = "evil-client".to_string();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &bad_aud)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_hs256_alg() {
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();

        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("kid-1".to_string());
        let key = jsonwebtoken::EncodingKey::from_secret(b"test-secret");
        let hs_token = encode(&header, &valid_claims(TEST_TENANT_GUID), &key).unwrap();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(hs_token),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_missing_id_token() {
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: None,
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    // ── Milestone 3: multi-tenant issuer / tenant isolation / nOAuth ─────────

    #[tokio::test]
    async fn rejects_issuer_mismatch() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // iss doesn't match https://login.microsoftonline.com/{tid}/v2.0
        let mut bad_iss = valid_claims(TEST_TENANT_GUID);
        bad_iss.iss = "https://evil.example.com/v2.0".to_string();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &bad_iss)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    #[tokio::test]
    async fn rejects_foreign_tenant_in_dedicated_mode() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(), // tenant_id = TEST_TENANT_GUID
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // Token comes from a different tenant
        let other_tenant = "00001111-2222-3333-4444-555566667777";
        let claims = valid_claims(other_tenant);

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthTenantInvalid));
    }

    #[tokio::test]
    async fn rejects_consumer_in_organizations_mode() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config_organizations(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let consumer_claims = valid_claims(CONSUMER_TENANT_GUID);

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &consumer_claims)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthTenantInvalid));
    }

    #[tokio::test]
    async fn rejects_unlisted_tenant_via_allowed_tenants() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let mut cfg = test_ms_config_common();
        cfg.allowed_tenants = Some(vec!["aaaabbbb-0000-0000-0000-000000000000".to_string()]);

        let p = MicrosoftProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // Token from an unlisted tenant
        let claims = valid_claims(TEST_TENANT_GUID);

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthTenantInvalid));
    }

    #[tokio::test]
    async fn noauth_unverified_email_yields_email_verified_false() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // xms_edov == "0" → unverified
        let mut claims = valid_claims(TEST_TENANT_GUID);
        claims.xms_edov = Some(serde_json::Value::String("0".to_string()));

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert!(!user.email_verified);
    }

    #[tokio::test]
    async fn noauth_missing_xms_edov_yields_email_verified_false() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        // No xms_edov, no email_verified → false
        let mut claims = valid_claims(TEST_TENANT_GUID);
        claims.xms_edov = None;
        claims.email_verified = None;

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert!(!user.email_verified);
    }

    #[tokio::test]
    async fn noauth_xms_edov_1_verified() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let claims = valid_claims(TEST_TENANT_GUID); // xms_edov = "1"

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert!(user.email_verified);
    }

    #[tokio::test]
    async fn consumer_tenant_email_verified_true_when_email_present() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        // common mode allows consumers
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config_common(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut claims = valid_claims(CONSUMER_TENANT_GUID);
        claims.xms_edov = None; // consumer path doesn't rely on xms_edov

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert!(user.email_verified); // email is present → verified for consumer tenant
    }

    #[tokio::test]
    async fn preferred_username_fallback_when_email_missing() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut claims = valid_claims(TEST_TENANT_GUID);
        claims.email = None;
        claims.preferred_username = Some("fallback@contoso.com".to_string());
        claims.xms_edov = Some(serde_json::Value::String("1".to_string()));

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert_eq!(user.email.as_deref(), Some("fallback@contoso.com"));
    }

    #[tokio::test]
    async fn missing_email_yields_email_verified_false() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut claims = valid_claims(TEST_TENANT_GUID);
        claims.email = None;
        claims.preferred_username = None;
        claims.xms_edov = Some(serde_json::Value::String("1".to_string()));

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let user = p.fetch_user_info(&tok).await.unwrap();
        assert!(user.email.is_none());
        assert!(!user.email_verified);
    }

    #[tokio::test]
    async fn rejects_empty_sub() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let mut claims = valid_claims(TEST_TENANT_GUID);
        claims.sub = "".to_string();

        let tok = TokenResponse {
            access_token: "at".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            expires_in: None,
            id_token: Some(mint_id_token("kid-1", &claims)),
            raw: HashMap::new(),
        };
        let err = p.fetch_user_info(&tok).await.unwrap_err();
        assert!(matches!(err, AppError::OAuthIdTokenInvalid));
    }

    // ── Milestone 4: end-to-end exchange + verify ────────────────────────────

    #[tokio::test]
    async fn end_to_end_exchange_and_user_info() {
        let server = MockServer::start().await;

        let claims = valid_claims(TEST_TENANT_GUID);
        let id_token = mint_id_token("kid-1", &claims);

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "access-token-xyz",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "refresh-xyz",
                "id_token": id_token
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body()))
            .expect(1)
            .mount(&server)
            .await;

        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            format!("{}/token", server.uri()),
            format!("{}/keys", server.uri()),
        )
        .unwrap();

        let tok = p.exchange_code("auth-code", "code-verifier").await.unwrap();
        assert_eq!(tok.access_token, "access-token-xyz");
        assert_eq!(tok.refresh_token.as_deref(), Some("refresh-xyz"));
        assert!(tok.id_token.is_some());

        let user = p.fetch_user_info(&tok).await.unwrap();
        assert_eq!(user.provider_id, "microsoft");
        assert_eq!(user.provider_user_id, "sub-abc123");
        assert_eq!(user.email.as_deref(), Some("user@example.com"));
        assert!(user.email_verified);
        assert_eq!(user.name.as_deref(), Some("Test User"));
        assert!(user.avatar_url.is_none());

        server.verify().await;
    }

    #[test]
    fn provider_id_is_microsoft() {
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();
        assert_eq!(p.id(), "microsoft");
    }

    #[tokio::test]
    async fn new_preserves_partial_overrides_without_blocking() {
        let mut cfg = test_ms_config();
        cfg.auth_url = Some("https://custom.example.com/auth".into());
        cfg.jwks_url = Some("https://custom.example.com/jwks".into());

        let p = MicrosoftProvider::new(&cfg, reqwest::Client::new()).unwrap();
        assert_eq!(p.auth_url.as_str(), "https://custom.example.com/auth");
        assert_eq!(p.jwks_url, "https://custom.example.com/jwks");
        assert_eq!(
            p.token_url,
            MS_TOKEN_TEMPLATE.replace("{tenant}", TEST_TENANT_GUID)
        );
        assert!(!p.token_url_overridden);
        assert!(p.jwks_url_overridden);
    }

    #[test]
    fn xms_edov_accepts_boolean_true_and_rejects_boolean_false() {
        let p = MicrosoftProvider::with_endpoints(
            &test_ms_config(),
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();

        let verified_claims = MicrosoftClaims {
            sub: "sub-1".into(),
            tid: Some(TEST_TENANT_GUID.into()),
            iss: None,
            email: Some("user@contoso.com".into()),
            preferred_username: None,
            name: None,
            xms_edov: Some(serde_json::Value::Bool(true)),
            email_verified: None,
        };
        assert!(p.extract_user_info(verified_claims).unwrap().email_verified);

        let unverified_claims = MicrosoftClaims {
            sub: "sub-2".into(),
            tid: Some(TEST_TENANT_GUID.into()),
            iss: None,
            email: Some("user@contoso.com".into()),
            preferred_username: None,
            name: None,
            xms_edov: Some(serde_json::Value::Bool(false)),
            email_verified: None,
        };
        assert!(
            !p.extract_user_info(unverified_claims)
                .unwrap()
                .email_verified
        );
    }

    #[tokio::test]
    async fn domain_alias_tenant_resolves_guid_from_discovery_issuer() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "authorization_endpoint": format!("{}/auth", server.uri()),
                "token_endpoint": format!("{}/token", server.uri()),
                "jwks_uri": format!("{}/keys", server.uri()),
                "issuer": format!("https://login.microsoftonline.com/{TEST_TENANT_GUID}/v2.0")
            })))
            .mount(&server)
            .await;

        let mut cfg = test_ms_config();
        cfg.tenant_id = Some("contoso.onmicrosoft.com".into());
        let mut p = MicrosoftProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/auth", server.uri()),
            format!("{}/token", server.uri()),
            format!("{}/keys", server.uri()),
        )
        .unwrap();
        p.discovery_url = format!(
            "{}/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            server.uri()
        );

        let resolved = p
            .ensure_discovered()
            .await
            .and_then(|d| d.tenant_guid.as_deref());
        assert_eq!(resolved, Some(TEST_TENANT_GUID));

        let matching_claims = MicrosoftClaims {
            sub: "sub-1".into(),
            tid: Some(TEST_TENANT_GUID.into()),
            iss: Some(format!(
                "https://login.microsoftonline.com/{TEST_TENANT_GUID}/v2.0"
            )),
            email: Some("user@contoso.com".into()),
            preferred_username: None,
            name: None,
            xms_edov: Some(serde_json::Value::Bool(true)),
            email_verified: None,
        };
        assert!(p.validate_tenant(&matching_claims, resolved).is_ok());

        let wrong_tid = "11111111-2222-3333-4444-555555555555";
        let mismatched_claims = MicrosoftClaims {
            sub: "sub-2".into(),
            tid: Some(wrong_tid.into()),
            iss: Some(format!(
                "https://login.microsoftonline.com/{wrong_tid}/v2.0"
            )),
            email: Some("user@other.com".into()),
            preferred_username: None,
            name: None,
            xms_edov: Some(serde_json::Value::Bool(true)),
            email_verified: None,
        };
        assert!(matches!(
            p.validate_tenant(&mismatched_claims, resolved),
            Err(AppError::OAuthTenantInvalid)
        ));
    }

    #[tokio::test]
    async fn domain_alias_tenant_retries_discovery_after_transient_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            ))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "authorization_endpoint": format!("{}/auth", server.uri()),
                "token_endpoint": format!("{}/token", server.uri()),
                "jwks_uri": format!("{}/keys", server.uri()),
                "issuer": format!("https://login.microsoftonline.com/{TEST_TENANT_GUID}/v2.0")
            })))
            .mount(&server)
            .await;

        let mut cfg = test_ms_config();
        cfg.tenant_id = Some("contoso.onmicrosoft.com".into());
        let mut p = MicrosoftProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            format!("{}/auth", server.uri()),
            format!("{}/token", server.uri()),
            format!("{}/keys", server.uri()),
        )
        .unwrap();
        p.discovery_url = format!(
            "{}/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            server.uri()
        );

        // First call hits 500 and must not permanently cache tenant_guid = None.
        let first = p
            .ensure_discovered()
            .await
            .and_then(|d| d.tenant_guid.as_deref());
        assert_eq!(first, None);

        // Second call retries discovery and resolves the tenant GUID.
        let second = p
            .ensure_discovered()
            .await
            .and_then(|d| d.tenant_guid.as_deref());
        assert_eq!(second, Some(TEST_TENANT_GUID));
    }

    #[test]
    fn extract_user_info_normalizes_email_to_nfc() {
        let cfg = test_ms_config();
        let p = MicrosoftProvider::with_endpoints(
            &cfg,
            reqwest::Client::new(),
            "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com/t/discovery/v2.0/keys",
        )
        .unwrap();

        let nfd_email = "  JE\u{0301}SSICA@Example.COM  ";
        let expected = crate::auth::service::normalize_email(nfd_email);
        assert_eq!(expected, "j\u{00e9}ssica@example.com");

        let from_email = MicrosoftClaims {
            sub: "sub-nfc-1".into(),
            tid: Some(CONSUMER_TENANT_GUID.into()),
            iss: None,
            email: Some(nfd_email.into()),
            preferred_username: None,
            name: None,
            xms_edov: None,
            email_verified: None,
        };
        let info = p.extract_user_info(from_email).unwrap();
        assert_eq!(info.email.as_deref(), Some(expected.as_str()));

        let from_preferred = MicrosoftClaims {
            sub: "sub-nfc-2".into(),
            tid: Some(CONSUMER_TENANT_GUID.into()),
            iss: None,
            email: Some("   ".into()),
            preferred_username: Some(nfd_email.into()),
            name: None,
            xms_edov: None,
            email_verified: None,
        };
        let info = p.extract_user_info(from_preferred).unwrap();
        assert_eq!(info.email.as_deref(), Some(expected.as_str()));

        let missing = MicrosoftClaims {
            sub: "sub-nfc-3".into(),
            tid: Some(CONSUMER_TENANT_GUID.into()),
            iss: None,
            email: None,
            preferred_username: None,
            name: None,
            xms_edov: None,
            email_verified: None,
        };
        let info = p.extract_user_info(missing).unwrap();
        assert_eq!(info.email, None);
    }
}
