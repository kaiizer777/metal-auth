#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use metal_auth::{AppConfig, AppError, Auth};
use metal_auth::{Config, ConfigError};

/// Process env is global; these cases mutate it, so they must not overlap.
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
struct EnvGuard(Vec<(String, Option<String>)>);

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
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

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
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

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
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

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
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

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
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

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn forwarded_header_is_ignored_until_a_proxy_hop_is_trusted() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use metal_auth::{AppState, RateLimitConfig, TotpConfig};
    use tower::ServiceExt;

    let cfg = Config {
        // No sender in this fixture: these cases assert routing, not mail.
        auth: metal_auth::AppConfig {
            require_email_verification: false,
            ..Default::default()
        },
        // One login attempt per window, so a second attempt is rejected only by the
        // shared bucket if the forwarded header was ignored.
        rate_limit: RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 300,
        },
        totp: TotpConfig {
            encryption_key: Some("00".repeat(32)),
            ..TotpConfig::default()
        },
        ..Config::default()
    };
    assert_eq!(cfg.trust_proxy_hops, 0);

    // The shared bucket lives in the DB-backed store, so this case needs
    // a real pool on its own database (fresh budget per run).
    let admin_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set: DB-backed tests require a live database");
    let db_name = format!(
        "metal_auth_test_envcfg_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin pool");
    // Safe: db_name is built from a fixed prefix and a UUID hex suffix.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{db_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create per-test database");
    admin.close().await;
    let test_url = {
        let base = admin_url
            .split(['?', '#'])
            .next()
            .expect("DATABASE_URL authority");
        let authority_end = base.find("://").expect("DATABASE_URL scheme") + 3;
        let slash = base[authority_end..]
            .find('/')
            .map(|i| authority_end + i)
            .unwrap_or(base.len());
        format!("{}/{db_name}", &base[..slash])
    };
    let pool = metal_auth::db::init_pool(&Config {
        database_url: test_url,
        ..Config::default()
    })
    .await
    .expect("migrated per-test pool");
    let state = AppState::with_configs_and_dispatcher(pool, cfg, None).expect("valid state");
    let router = metal_auth::handler::create_router(state).expect("router");

    let login = |forwarded: &'static str, email: &'static str| {
        let body = format!(r#"{{"email":"{email}","password":"WrongPass_1!"}}"#);
        Request::builder()
            .method("POST")
            .uri("/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", forwarded)
            .body(Body::from(body))
            .expect("request")
    };

    let first = router
        .clone()
        .oneshot(login("203.0.113.1", "first@example.com"))
        .await
        .expect("first response");
    let second = router
        .oneshot(login("203.0.113.2", "second@example.com"))
        .await
        .expect("second response");

    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        second.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "distinct X-Forwarded-For values must share the peer bucket when hops = 0"
    );
}
