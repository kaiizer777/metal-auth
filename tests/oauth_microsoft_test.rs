use std::collections::HashMap;

use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use metal_auth::oauth::microsoft::{CONSUMER_TENANT_GUID, MicrosoftProvider};
use metal_auth::oauth::provider::{OAuthProvider, TokenResponse};
use metal_auth::{AppError, ProviderConfig};
use serde::Serialize;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC9JztAtKCKHeqw\nO/NFph+PsTY+DkJrhrvgcnbt9NleRcJ1qPNi6ADQ8y8QCEZPz+GBrKJ57dCJRhqW\nIA8rA9dbm7vlH5wRVOj5M9p3Wt7dGZmDxSPxZ35yzgMhH+Q13j245NW5CbnVRgr8\nxMt3Sdc6ObmcioBAnzzLCA0h2VWJIbbgWdzQb+IWqt+rNjzDlMNCwIowHfsNyLK5\nKPCw4XUCKXKKzsly9XGJp/L1dNVjzSROdu8RZXn/swiAgEZ3hXi564dJcrj+FXsx\nehXGhNnUYKw6QNMKG5bzb0rZuIAEVS4hpkuc6yVVYXBzD6q2HXSjn+FibXRx2wPI\nGbDUTVKJAgMBAAECggEAGNJFHECXsIgse+PiEIm0Ko7+pzYH0URk8xcSNDelLpHI\n6te42InJUaIX0urDD0YgOXwF9ioW62yfoIOkeeiPIh5VkcOMH1odGFaNnIv4Ittx\nIbGE/fCuzzHphzdAIzF+t/yPbzCviiUe2/yXFphB/goFKV2jZtd+isYLsx1p9AyW\nwSXlWpRC0ont8exXVy57QwKamIUJ9Avqkg/OM+BDCJm+YjH/aDXDJ3MbWkQ1HjNx\n7JeZzPO9ILoRoGeZ3KtsNV9DOtpHmKqxOqPcGkphRcL+KXtRXkDfJGj3haRtJXEA\nlJb0kzFfUimSSyja2fxLWg7TwKz+HlB/YfOXkaf8YQKBgQDj2jiGJyD7nnf2/TZ2\nR1BnkjwwYkQrG/HJ0KlGg8jfxS8UahHHeZqSMOU0Bb4Z5jP7TNwyqNMTC2zx35vP\nXZQyyBcZM/yVbQX+/3BsxIv6q2klz/+HiI88hT9nHOURKXdcSA3yYu5y9ZQU96Ib\nwJRe8bxu12S/7dxAQYMht4XiSwKBgQDUhSiG/VLJsLwQGJ4ZurlzOI7mc5tYmr5s\nLurR1fuP+TREDa0BMaPhkq4us7c6G/G+jomjRK+hpEhmVOOu799i+VjRUza4jeWE\nIitGeRZLgmFhXsfCSniqSb+b3GGE8kJfnVwQh66DHgyR4BE4MRiGJVI/W58+xrcm\n/sKR0Fl5+wKBgB8E5FEPHqRirH5JdpKfnsia1erYVeNwiHgrGgBpjH06QPCMiCMZ\n4PsqAOoWJg0sk8MQcaHL7gBXu9spz/JpEPXg25QoyagmEXznlYyZLV1Q3J2zNVxk\nMOvSUBFfk6fEd2VuwcdPxJqN6Dz6gW05yHkse7SzShn+7c8pnAqJC4cFAoGAFqxe\nNoiwXHROnCkENRqGzpQqKswKttlLl58pzllWDXY47UnIO2hgY6CSlMj3s2tnzzzF\n0nVxh31PfBtybyeIXbbckvidzfLVmdNLaqlgh43RdeH2zfPEC+byWl6YyOZPzoOr\nXtga9kIudSHCtIwIYcd5jujnhHsO70oe2A+yfCECgYBSZcbi2qrjyHTahqqWQkx1\nZPvNNEfsMUT+61vwCTCKvtYoFurP1qHMwwGNQU1jb0z66beBq2JzsMs25EopkAJ4\nzzllk6vQJkvzYkPDb9ntLDK7fpM3MeuDlq79VsJKpPhK/GxUDZiXRKnVOx13RXG5\nqaFHQWXrR+Tne43oPjXUXw==\n-----END PRIVATE KEY-----";

const TEST_RSA_N: &str = "vSc7QLSgih3qsDvzRaYfj7E2Pg5Ca4a74HJ27fTZXkXCdajzYugA0PMvEAhGT8_hgayiee3QiUYaliAPKwPXW5u75R-cEVTo-TPad1re3RmZg8Uj8Wd-cs4DIR_kNd49uOTVuQm51UYK_MTLd0nXOjm5nIqAQJ88ywgNIdlViSG24Fnc0G_iFqrfqzY8w5TDQsCKMB37DciyuSjwsOF1Ailyis7JcvVxiafy9XTVY80kTnbvEWV5_7MIgIBGd4V4ueuHSXK4_hV7MXoVxoTZ1GCsOkDTChuW829K2biABFUuIaZLnOslVWFwcw-qth10o5_hYm10cdsDyBmw1E1SiQ";
const TEST_RSA_E: &str = "AQAB";
const TEST_TENANT_GUID: &str = "aaaabbbb-cccc-dddd-eeee-ffffaaaabbbb";

#[derive(Debug, Serialize)]
struct TestClaims {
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
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xms_edov: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
}

fn base_config(tenant_id: Option<&str>) -> ProviderConfig {
    ProviderConfig {
        client_id: "ms-client-id".to_string(),
        client_secret: "ms-client-secret".to_string(),
        redirect_uri: "https://app.example.com/auth/microsoft/callback".to_string(),
        scopes: vec![],
        enabled: true,
        tenant_id: tenant_id.map(str::to_string),
        ..Default::default()
    }
}

fn valid_claims(tenant: &str) -> TestClaims {
    let now = Utc::now().timestamp();
    TestClaims {
        iss: format!("https://login.microsoftonline.com/{tenant}/v2.0"),
        aud: "ms-client-id".to_string(),
        exp: now + 3600,
        iat: now,
        sub: "sub-abc123".to_string(),
        tid: Some(tenant.to_string()),
        email: Some("User@Example.com".to_string()),
        name: Some("Test User".to_string()),
        xms_edov: Some(serde_json::Value::String("1".to_string())),
        email_verified: None,
    }
}

fn mint_id_token(kid: &str, claims: &TestClaims) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).expect("valid test RSA PEM");
    encode(&header, claims, &key).expect("encode test ID token")
}

fn jwks_payload(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": TEST_RSA_N,
            "e": TEST_RSA_E
        }]
    })
}

fn token_with_id_token(id_token: Option<String>) -> TokenResponse {
    TokenResponse {
        access_token: "at-123".to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        expires_in: Some(3600),
        id_token,
        raw: HashMap::new(),
    }
}

fn provider_with_server(cfg: &ProviderConfig, server: &MockServer) -> MicrosoftProvider {
    MicrosoftProvider::with_endpoints(
        cfg,
        reqwest::Client::new(),
        format!("{}/authorize", server.uri()),
        format!("{}/token", server.uri()),
        format!("{}/keys", server.uri()),
    )
    .expect("construct MicrosoftProvider")
}

#[test]
fn auth_url_includes_pkce_state_and_default_scopes() {
    let cfg = base_config(Some(TEST_TENANT_GUID));
    let provider = MicrosoftProvider::with_endpoints(
        &cfg,
        reqwest::Client::new(),
        "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
        "https://login.microsoftonline.com/t/oauth2/v2.0/token",
        "https://login.microsoftonline.com/t/discovery/v2.0/keys",
    )
    .expect("construct MicrosoftProvider");

    let url = reqwest::Url::parse(&provider.auth_url("state-xyz", "challenge-123"))
        .expect("valid auth_url");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(provider.id(), "microsoft");
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("response_mode").map(String::as_str),
        Some("query")
    );
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("ms-client-id")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("https://app.example.com/auth/microsoft/callback")
    );
    assert_eq!(
        query.get("scope").map(String::as_str),
        Some("openid profile email offline_access")
    );
    assert_eq!(query.get("state").map(String::as_str), Some("state-xyz"));
    assert_eq!(
        query.get("code_challenge").map(String::as_str),
        Some("challenge-123")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
}

#[test]
fn auth_url_uses_custom_scopes_when_configured() {
    let mut cfg = base_config(Some(TEST_TENANT_GUID));
    cfg.scopes = vec!["openid".to_string(), "User.Read".to_string()];

    let provider = MicrosoftProvider::with_endpoints(
        &cfg,
        reqwest::Client::new(),
        "https://login.microsoftonline.com/t/oauth2/v2.0/authorize",
        "https://login.microsoftonline.com/t/oauth2/v2.0/token",
        "https://login.microsoftonline.com/t/discovery/v2.0/keys",
    )
    .expect("construct MicrosoftProvider");

    let url = reqwest::Url::parse(&provider.auth_url("state-1", "chal-1")).expect("valid auth_url");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("scope").map(String::as_str),
        Some("openid User.Read")
    );
}

#[tokio::test]
async fn new_constructor_uses_cfg_endpoint_overrides() {
    let server = MockServer::start().await;
    let id_token = mint_id_token("kid-1", &valid_claims(TEST_TENANT_GUID));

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
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut cfg = base_config(Some(TEST_TENANT_GUID));
    cfg.auth_url = Some(format!("{}/authorize", server.uri()));
    cfg.token_url = Some(format!("{}/token", server.uri()));
    cfg.userinfo_url = Some(format!("{}/keys", server.uri()));

    let provider = MicrosoftProvider::new(&cfg, reqwest::Client::new()).expect("construct");
    let tokens = provider
        .exchange_code("auth-code", "pkce-verifier")
        .await
        .expect("exchange_code");
    let user = provider
        .fetch_user_info(&tokens)
        .await
        .expect("fetch_user_info");

    assert_eq!(user.provider_id, "microsoft");
    assert_eq!(user.provider_user_id, "sub-abc123");
    assert_eq!(user.email.as_deref(), Some("user@example.com"));
    assert!(user.email_verified);
    assert_eq!(user.name.as_deref(), Some("Test User"));
}

#[tokio::test]
async fn exchange_code_rejects_missing_id_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "at-123",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);
    let err = provider
        .exchange_code("auth-code", "pkce-verifier")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::OAuthIdTokenInvalid));
}

#[tokio::test]
async fn fetch_user_info_rejects_missing_or_empty_id_token() {
    let server = MockServer::start().await;
    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);

    let err_none = provider
        .fetch_user_info(&token_with_id_token(None))
        .await
        .unwrap_err();
    assert!(matches!(err_none, AppError::OAuthIdTokenInvalid));

    let err_empty = provider
        .fetch_user_info(&token_with_id_token(Some("   ".to_string())))
        .await
        .unwrap_err();
    assert!(matches!(err_empty, AppError::OAuthIdTokenInvalid));
}

#[tokio::test]
async fn jwks_cache_hit_fetches_keys_once() {
    let server = MockServer::start().await;
    let id_token = mint_id_token("kid-1", &valid_claims(TEST_TENANT_GUID));

    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .expect(1)
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);
    let tok = token_with_id_token(Some(id_token));

    provider.fetch_user_info(&tok).await.expect("first fetch");
    provider
        .fetch_user_info(&tok)
        .await
        .expect("second fetch from cache");

    server.verify().await;
}

#[tokio::test]
async fn unknown_kid_triggers_refresh_and_cooldown_blocks_immediate_retry() {
    let server = MockServer::start().await;
    let id_token = mint_id_token("kid-missing", &valid_claims(TEST_TENANT_GUID));

    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-other")))
        .expect(1)
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);
    let tok = token_with_id_token(Some(id_token));

    let err1 = provider.fetch_user_info(&tok).await.unwrap_err();
    assert!(matches!(err1, AppError::OAuthIdTokenInvalid));

    let err2 = provider.fetch_user_info(&tok).await.unwrap_err();
    assert!(matches!(err2, AppError::OAuthIdTokenInvalid));

    server.verify().await;
}

#[tokio::test]
async fn rejects_expired_id_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut claims = valid_claims(TEST_TENANT_GUID);
    claims.exp = Utc::now().timestamp() - 300;
    let tok = token_with_id_token(Some(mint_id_token("kid-1", &claims)));

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);
    let err = provider.fetch_user_info(&tok).await.unwrap_err();
    assert!(matches!(err, AppError::OAuthIdTokenInvalid));
}

#[tokio::test]
async fn rejects_wrong_audience() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut claims = valid_claims(TEST_TENANT_GUID);
    claims.aud = "other-client-id".to_string();
    let tok = token_with_id_token(Some(mint_id_token("kid-1", &claims)));

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);
    let err = provider.fetch_user_info(&tok).await.unwrap_err();
    assert!(matches!(err, AppError::OAuthIdTokenInvalid));
}

#[tokio::test]
async fn rejects_mismatched_iss_and_tid() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut claims = valid_claims(TEST_TENANT_GUID);
    claims.iss = "https://login.microsoftonline.com/different-tenant/v2.0".to_string();
    let tok = token_with_id_token(Some(mint_id_token("kid-1", &claims)));

    let provider = provider_with_server(&base_config(Some("common")), &server);
    let err = provider.fetch_user_info(&tok).await.unwrap_err();
    assert!(matches!(err, AppError::OAuthIdTokenInvalid));
}

#[tokio::test]
async fn allowed_tenants_rejects_unlisted_and_accepts_listed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut cfg = base_config(Some("common"));
    cfg.allowed_tenants = Some(vec![TEST_TENANT_GUID.to_string()]);
    let provider = provider_with_server(&cfg, &server);

    let unlisted_tok = token_with_id_token(Some(mint_id_token(
        "kid-1",
        &valid_claims("11111111-2222-3333-4444-555555555555"),
    )));
    let err = provider.fetch_user_info(&unlisted_tok).await.unwrap_err();
    assert!(matches!(err, AppError::OAuthTenantInvalid));

    let listed_tok = token_with_id_token(Some(mint_id_token(
        "kid-1",
        &valid_claims(TEST_TENANT_GUID),
    )));
    let user = provider
        .fetch_user_info(&listed_tok)
        .await
        .expect("listed tenant accepted");
    assert_eq!(user.provider_user_id, "sub-abc123");
}

#[tokio::test]
async fn accepts_personal_consumer_tenant_in_common_mode() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let mut claims = valid_claims(CONSUMER_TENANT_GUID);
    claims.xms_edov = None;
    let tok = token_with_id_token(Some(mint_id_token("kid-1", &claims)));

    let provider = provider_with_server(&base_config(Some("common")), &server);
    let user = provider
        .fetch_user_info(&tok)
        .await
        .expect("consumer tenant accepted");
    assert!(user.email_verified);
}

#[tokio::test]
async fn noauth_defense_requires_xms_edov_for_org_email_verification() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);

    let mut edov_one = valid_claims(TEST_TENANT_GUID);
    edov_one.xms_edov = Some(serde_json::Value::String("1".to_string()));
    let u1 = provider
        .fetch_user_info(&token_with_id_token(Some(mint_id_token(
            "kid-1", &edov_one,
        ))))
        .await
        .expect("xms_edov=1");
    assert!(u1.email_verified);

    let mut edov_zero = valid_claims(TEST_TENANT_GUID);
    edov_zero.xms_edov = Some(serde_json::Value::String("0".to_string()));
    let u2 = provider
        .fetch_user_info(&token_with_id_token(Some(mint_id_token(
            "kid-1", &edov_zero,
        ))))
        .await
        .expect("xms_edov=0");
    assert!(!u2.email_verified);

    let mut edov_absent = valid_claims(TEST_TENANT_GUID);
    edov_absent.xms_edov = None;
    let u3 = provider
        .fetch_user_info(&token_with_id_token(Some(mint_id_token(
            "kid-1",
            &edov_absent,
        ))))
        .await
        .expect("xms_edov=None");
    assert!(!u3.email_verified);
}

#[tokio::test]
async fn org_email_verified_claim_acts_as_verification_fallback() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_payload("kid-1")))
        .mount(&server)
        .await;

    let provider = provider_with_server(&base_config(Some(TEST_TENANT_GUID)), &server);

    let mut verified_fallback = valid_claims(TEST_TENANT_GUID);
    verified_fallback.xms_edov = None;
    verified_fallback.email_verified = Some(true);
    let user = provider
        .fetch_user_info(&token_with_id_token(Some(mint_id_token(
            "kid-1",
            &verified_fallback,
        ))))
        .await
        .expect("email_verified=true fallback");
    assert!(user.email_verified);

    let mut unverified_fallback = valid_claims(TEST_TENANT_GUID);
    unverified_fallback.xms_edov = None;
    unverified_fallback.email_verified = Some(false);
    let user_false = provider
        .fetch_user_info(&token_with_id_token(Some(mint_id_token(
            "kid-1",
            &unverified_fallback,
        ))))
        .await
        .expect("email_verified=false fallback");
    assert!(!user_false.email_verified);
}
