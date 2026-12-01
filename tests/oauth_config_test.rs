use std::collections::HashMap;

use metal_auth::{Config, ConfigError, OAuthConfig, ProviderConfig, SUPPORTED_PROVIDERS};

const VALID_STATE_SECRET: &str = "0123456789abcdef0123456789abcdef";

fn enabled_provider() -> ProviderConfig {
    ProviderConfig::new(
        "client-id-123",
        "client-secret-xyz",
        "https://app.example.com/auth/oauth/callback",
        Vec::new(),
        true,
    )
}

fn base_env() -> HashMap<String, String> {
    HashMap::from([
        (
            "DATABASE_URL".to_string(),
            "postgres://postgres:postgres@localhost/metal_auth".to_string(),
        ),
        (
            "BASE_URL".to_string(),
            "https://app.example.com".to_string(),
        ),
    ])
}

fn lookup_from_map(
    map: &HashMap<String, String>,
) -> impl Fn(&str) -> Result<String, std::env::VarError> + '_ {
    move |key| map.get(key).cloned().ok_or(std::env::VarError::NotPresent)
}

#[test]
fn validate_rejects_unsupported_provider_key() {
    let mut cfg = OAuthConfig {
        state_secret: VALID_STATE_SECRET.to_string(),
        ..Default::default()
    };
    cfg.providers
        .insert("gitlab".to_string(), ProviderConfig::default());

    let err = cfg.validate().expect_err("unsupported provider key");
    assert!(matches!(
        err,
        ConfigError::InvalidValue {
            field: "oauth.providers",
            ..
        }
    ));
}

#[test]
fn validate_enforces_credentials_on_enabled_providers() {
    for slug in ["google", "github", "microsoft", "discord", "facebook", "x"] {
        let mut missing_id = enabled_provider();
        missing_id.client_id = "   ".to_string();
        let cfg = OAuthConfig {
            providers: HashMap::from([(slug.to_string(), missing_id)]),
            state_secret: VALID_STATE_SECRET.to_string(),
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidValue {
                field: "oauth.provider.client_id",
                ..
            })
        ));

        let mut missing_uri = enabled_provider();
        missing_uri.redirect_uri = "".to_string();
        let cfg = OAuthConfig {
            providers: HashMap::from([(slug.to_string(), missing_uri)]),
            state_secret: VALID_STATE_SECRET.to_string(),
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidValue {
                field: "oauth.provider.redirect_uri",
                ..
            })
        ));

        let mut missing_secret = enabled_provider();
        missing_secret.client_secret = "  ".to_string();
        let cfg = OAuthConfig {
            providers: HashMap::from([(slug.to_string(), missing_secret)]),
            state_secret: VALID_STATE_SECRET.to_string(),
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidValue {
                field: "oauth.provider.client_secret",
                ..
            })
        ));

        let cfg = OAuthConfig {
            providers: HashMap::from([(slug.to_string(), enabled_provider())]),
            state_secret: VALID_STATE_SECRET.to_string(),
            ..Default::default()
        };
        cfg.validate()
            .unwrap_or_else(|e| panic!("expected {slug} to validate: {e:?}"));
    }
}

#[test]
fn validate_apple_secret_or_p8_and_disabled_providers() {
    let mut apple_missing = enabled_provider();
    apple_missing.client_secret.clear();
    let cfg = OAuthConfig {
        providers: HashMap::from([("apple".to_string(), apple_missing)]),
        state_secret: VALID_STATE_SECRET.to_string(),
        ..Default::default()
    };
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InvalidValue {
            field: "oauth.provider.apple",
            ..
        })
    ));

    let mut apple_p8 = enabled_provider();
    apple_p8.client_secret.clear();
    apple_p8.team_id = Some("TEAM123".to_string());
    apple_p8.key_id = Some("KEY123".to_string());
    apple_p8.private_key =
        Some("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----".to_string());
    let cfg = OAuthConfig {
        providers: HashMap::from([("apple".to_string(), apple_p8)]),
        state_secret: VALID_STATE_SECRET.to_string(),
        ..Default::default()
    };
    cfg.validate().expect("apple with p8 credentials");

    // Disabled provider with empty credentials and empty state_secret is allowed
    let disabled_cfg = OAuthConfig {
        providers: HashMap::from([("microsoft".to_string(), ProviderConfig::default())]),
        state_secret: String::new(),
        ..Default::default()
    };
    disabled_cfg.validate().expect("disabled provider allowed");
}

#[test]
fn validate_rejects_short_state_secret_when_enabled() {
    let cfg = OAuthConfig {
        providers: HashMap::from([("discord".to_string(), enabled_provider())]),
        state_secret: "too-short-31-bytes-secret-12345".to_string(),
        ..Default::default()
    };
    assert_eq!(cfg.state_secret.len(), 31);
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InvalidValue {
            field: "oauth.state_secret",
            ..
        })
    ));
}

#[test]
fn from_lookup_parses_microsoft_facebook_and_endpoint_overrides() {
    let mut env = base_env();
    env.insert(
        "OAUTH_MICROSOFT_TENANT_ID".to_string(),
        "contoso.onmicrosoft.com".to_string(),
    );
    env.insert(
        "OAUTH_MICROSOFT_ALLOWED_TENANTS".to_string(),
        " tenant-a , , tenant-b,tenant-c ".to_string(),
    );
    env.insert(
        "OAUTH_FACEBOOK_APPSECRET_PROOF_ENABLED".to_string(),
        "true".to_string(),
    );
    env.insert(
        "OAUTH_DISCORD_AUTH_URL".to_string(),
        "https://mock.local/discord/auth".to_string(),
    );
    env.insert(
        "OAUTH_DISCORD_TOKEN_URL".to_string(),
        "https://mock.local/discord/token".to_string(),
    );
    env.insert(
        "OAUTH_DISCORD_USERINFO_URL".to_string(),
        "https://mock.local/discord/me".to_string(),
    );

    let cfg = Config::from_lookup(lookup_from_map(&env)).expect("parse config");

    for slug in SUPPORTED_PROVIDERS {
        assert!(cfg.oauth.providers.contains_key(*slug));
    }

    let ms = &cfg.oauth.providers["microsoft"];
    assert_eq!(ms.tenant_id.as_deref(), Some("contoso.onmicrosoft.com"));
    assert_eq!(
        ms.allowed_tenants,
        Some(vec![
            "tenant-a".to_string(),
            "tenant-b".to_string(),
            "tenant-c".to_string(),
        ])
    );

    let fb = &cfg.oauth.providers["facebook"];
    assert_eq!(fb.appsecret_proof_enabled, Some(true));

    let discord = &cfg.oauth.providers["discord"];
    assert_eq!(
        discord.auth_url.as_deref(),
        Some("https://mock.local/discord/auth")
    );
    assert_eq!(
        discord.token_url.as_deref(),
        Some("https://mock.local/discord/token")
    );
    assert_eq!(
        discord.userinfo_url.as_deref(),
        Some("https://mock.local/discord/me")
    );

    // Invalid boolean on appsecret_proof_enabled fails loudly
    env.insert(
        "OAUTH_FACEBOOK_APPSECRET_PROOF_ENABLED".to_string(),
        "not-a-bool".to_string(),
    );
    assert!(matches!(
        Config::from_lookup(lookup_from_map(&env)),
        Err(ConfigError::InvalidEnvVar(
            "OAUTH_FACEBOOK_APPSECRET_PROOF_ENABLED"
        ))
    ));
}

#[test]
fn debug_redacts_secrets_in_provider_and_oauth_config() {
    let raw_secret = "super-secret-client-value-991";
    let raw_p8 = "super-secret-apple-private-key-992";
    let raw_state_secret = "super-secret-hmac-state-key-993-012345";

    let mut provider = enabled_provider();
    provider.client_secret = raw_secret.to_string();
    provider.private_key = Some(raw_p8.to_string());

    let provider_dbg = format!("{provider:?}");
    assert!(provider_dbg.contains("[REDACTED]"));
    assert!(!provider_dbg.contains(raw_secret));
    assert!(!provider_dbg.contains(raw_p8));

    let oauth_cfg = OAuthConfig {
        providers: HashMap::from([("apple".to_string(), provider)]),
        state_secret: raw_state_secret.to_string(),
        ..Default::default()
    };
    let oauth_dbg = format!("{oauth_cfg:?}");
    assert!(oauth_dbg.contains("[REDACTED]"));
    assert!(!oauth_dbg.contains(raw_state_secret));
    assert!(!oauth_dbg.contains(raw_secret));
    assert!(!oauth_dbg.contains(raw_p8));
}
