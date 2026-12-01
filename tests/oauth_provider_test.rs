use metal_auth::oauth::provider::create_provider;
use metal_auth::{AppError, ProviderConfig, SUPPORTED_PROVIDERS, build_oauth_http_client};

fn provider_config_for(slug: &str, enabled: bool) -> ProviderConfig {
    let mut cfg = ProviderConfig::new(
        "client-id-123",
        "client-secret-xyz",
        "https://app.example.com/auth/oauth/callback",
        Vec::new(),
        enabled,
    );
    if slug == "microsoft" {
        cfg.auth_url = Some("https://login.example.com/oauth2/v2.0/authorize".to_string());
        cfg.token_url = Some("https://login.example.com/oauth2/v2.0/token".to_string());
        cfg.userinfo_url = Some("https://graph.example.com/oidc/userinfo".to_string());
    }
    cfg
}

#[test]
fn supported_providers_contains_all_seven_slugs() {
    let expected = [
        "google",
        "github",
        "apple",
        "microsoft",
        "discord",
        "facebook",
        "x",
    ];
    assert_eq!(SUPPORTED_PROVIDERS.len(), expected.len());
    for slug in expected {
        assert!(SUPPORTED_PROVIDERS.contains(&slug), "missing slug {slug}");
    }
}

#[test]
fn create_provider_dispatches_all_supported_providers_with_shared_client() {
    let client = build_oauth_http_client().expect("build shared oauth http client");
    let state = "state-token-abc";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    for &slug in SUPPORTED_PROVIDERS {
        let cfg = provider_config_for(slug, true);
        let provider = create_provider(slug, &cfg, client.clone())
            .unwrap_or_else(|e| panic!("failed to create provider {slug}: {e:?}"));

        assert_eq!(provider.id(), slug);

        let url = provider.auth_url(state, challenge);
        assert!(
            url.contains("code_challenge_method=S256"),
            "{slug} missing S256 in {url}"
        );
        assert!(
            url.contains(&format!("code_challenge={challenge}")),
            "{slug} missing code_challenge in {url}"
        );
        assert!(
            url.contains(&format!("state={state}")),
            "{slug} missing state in {url}"
        );
        assert_eq!(provider.get_authorization_url(state, challenge), url);
    }
}

#[test]
fn create_provider_rejects_disabled_unknown_empty_and_uppercase_slugs() {
    let client = build_oauth_http_client().expect("build oauth http client");

    for &slug in SUPPORTED_PROVIDERS {
        let disabled_cfg = provider_config_for(slug, false);
        assert!(matches!(
            create_provider(slug, &disabled_cfg, client.clone()),
            Err(AppError::OAuthProviderNotFound)
        ));
    }

    let enabled_cfg = provider_config_for("google", true);
    for invalid_slug in ["", "Google", "GITHUB", "gitlab", "okta"] {
        assert!(matches!(
            create_provider(invalid_slug, &enabled_cfg, client.clone()),
            Err(AppError::OAuthProviderNotFound)
        ));
    }
}
