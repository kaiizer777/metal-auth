use metal_auth::{AppConfig, AppError, Auth, Config, ConfigError};

/// Process env is global; these cases mutate it, so they must not overlap.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvGuard(Vec<(String, Option<String>)>);

impl EnvGuard {
    fn set(vars: &[(&str, &str)]) -> Self {
        let saved = vars
            .iter()
            .map(|(key, _)| ((*key).to_string(), std::env::var(key).ok()))
            .collect();
        for (key, value) in vars {
            // SAFETY: callers hold ENV_LOCK for the guard's lifetime.
            unsafe { std::env::set_var(key, value) };
        }
        Self(saved)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            // SAFETY: callers hold ENV_LOCK for the guard's lifetime.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

fn unreachable_config(auth: AppConfig) -> Config {
    Config {
        database_url: "postgres://invalid:invalid@127.0.0.1:1/nonexistent".into(),
        auth,
        ..Config::default()
    }
}

fn lookup_with(overrides: &[(&str, &str)]) -> impl Fn(&str) -> Result<String, std::env::VarError> {
    let overrides: Vec<(String, String)> = overrides
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |key: &str| match key {
        "DATABASE_URL" => Ok("postgres://localhost/test".into()),
        "BASE_URL" => Ok("https://example.com".into()),
        _ => match overrides.iter().find(|(k, _)| k == key) {
            Some((_, v)) => Ok(v.clone()),
            None => Err(std::env::VarError::NotPresent),
        },
    }
}

#[tokio::test]
async fn auth_new_ignores_ambient_auth_env() {
    let guard = ENV_LOCK.lock().await;
    let _env = EnvGuard::set(&[("ARGON2_M_COST", "100")]);

    // Ambient value is rejected by validation, yet the config carries a valid auth
    // section: the only failure may be the unreachable database.
    let result = Auth::new(unreachable_config(AppConfig::default())).await;
    drop(_env);
    drop(guard);

    assert!(
        matches!(result, Err(AppError::DatabaseUnavailable(_))),
        "Auth::new must read auth settings from Config, not the environment"
    );
}

#[tokio::test]
async fn auth_from_env_rejects_ambient_auth_env() {
    let guard = ENV_LOCK.lock().await;
    let _env = EnvGuard::set(&[
        ("DATABASE_URL", "postgres://localhost/test"),
        ("BASE_URL", "https://example.com"),
        ("ARGON2_M_COST", "100"),
    ]);

    let result = Auth::from_env().await;
    drop(_env);
    drop(guard);

    assert!(
        matches!(result, Err(AppError::Config(_))),
        "Auth::from_env is the explicit env entry point and must validate it"
    );
}

#[test]
fn config_from_lookup_derives_auth_settings() {
    let cfg = Config::from_lookup(lookup_with(&[
        ("ARGON2_M_COST", "20000"),
        ("REQUIRE_EMAIL_VERIFICATION", "false"),
    ]))
    .expect("load overridden auth settings");

    assert_eq!(cfg.auth.argon2_m_cost, 20000);
    assert!(!cfg.auth.require_email_verification);
}

#[test]
fn config_from_lookup_rejects_non_boolean_verification_flag() {
    assert!(matches!(
        Config::from_lookup(lookup_with(&[("REQUIRE_EMAIL_VERIFICATION", "maybe")])),
        Err(ConfigError::InvalidValue {
            field: "REQUIRE_EMAIL_VERIFICATION",
            ..
        })
    ));
}

#[test]
fn config_from_lookup_reads_infra_knobs() {
    let cfg = Config::from_lookup(lookup_with(&[
        ("MAX_CONNECTIONS", "50"),
        ("TRUST_PROXY_HOPS", "2"),
    ]))
    .expect("load overridden infra settings");

    assert_eq!(cfg.max_connections, 50);
    assert_eq!(cfg.trust_proxy_hops, 2);
}

#[test]
fn config_from_lookup_defaults_infra_knobs() {
    let cfg = Config::from_lookup(lookup_with(&[])).expect("load defaults");

    assert_eq!(cfg.max_connections, 25);
    assert_eq!(cfg.trust_proxy_hops, 0);
}

#[test]
fn config_from_lookup_rejects_invalid_trust_proxy_hops() {
    assert!(matches!(
        Config::from_lookup(lookup_with(&[("TRUST_PROXY_HOPS", "x")])),
        Err(ConfigError::InvalidValue {
            field: "TRUST_PROXY_HOPS",
            ..
        })
    ));
}

#[test]
fn zero_max_connections_fails_validation() {
    assert!(matches!(
        Config::from_lookup(lookup_with(&[("MAX_CONNECTIONS", "0")])),
        Err(ConfigError::InvalidValue {
            field: "max_connections",
            ..
        })
    ));
}
