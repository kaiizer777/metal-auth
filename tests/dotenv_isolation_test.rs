//! Proof that library code reads no `.env` file: a stray file in the working directory
//! must not change construction, and only `Auth::from_env` may read the real environment.

use std::process::{Command, Output};

const STRAY_ARGON2_COST: &str = "100";

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn isolated_dir_with_stray_dotenv() -> (std::path::PathBuf, TempDirGuard) {
    let dir = std::env::temp_dir().join(format!("metal_auth_dotenv_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create isolated temp dir");
    std::fs::write(
        dir.join(".env"),
        format!("ARGON2_M_COST={STRAY_ARGON2_COST}\nREQUIRE_EMAIL_VERIFICATION=false\n"),
    )
    .expect("write stray .env");
    let guard = TempDirGuard(dir.clone());
    (dir, guard)
}

fn child_output(dir: &std::path::Path, test: &str, extra_env: &[(&str, &str)]) -> Output {
    let current_exe = std::env::current_exe().expect("test binary path");
    let mut cmd = Command::new(current_exe);
    cmd.args([test, "--exact", "--ignored", "--nocapture"])
        .current_dir(dir)
        // The file must be the only place these values exist for the first case.
        .env_remove("DATABASE_URL")
        .env_remove("BASE_URL")
        .env_remove("ARGON2_M_COST")
        .env_remove("ARGON2_T_COST")
        .env_remove("ARGON2_P_COST")
        .env_remove("PASSWORD_MIN_LEN")
        .env_remove("PASSWORD_MAX_LEN")
        .env_remove("VERIFICATION_TOKEN_TTL_SECS")
        .env_remove("RESET_TOKEN_TTL_SECS")
        .env_remove("REQUIRE_EMAIL_VERIFICATION")
        .env("TEST_SKIP_DOTENV", "1");
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    cmd.output().expect("execute isolated child process")
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Child case: a valid in-memory `Config` must reach the database and never fail on the
/// `ARGON2_M_COST=100` sitting in the working directory's `.env`.
#[test]
#[ignore = "invoked as an isolated child process by a_stray_dotenv_is_inert"]
fn child_auth_new_uses_config_only() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    let result = runtime.block_on(async {
        let cfg = metal_auth::Config {
            database_url: "postgres://invalid:invalid@127.0.0.1:1/nonexistent".into(),
            ..metal_auth::Config::default()
        };
        metal_auth::Auth::new(cfg).await
    });
    match result {
        Ok(_) => println!("AUTH_NEW_UNEXPECTED_OK"),
        Err(error) => println!("AUTH_NEW_ERR:{error:?}"),
    }
}

/// Child case: `Auth::from_env` is the explicit env entry point and must validate it.
#[test]
#[ignore = "invoked as an isolated child process by a_stray_dotenv_is_inert"]
fn child_auth_from_env_reads_environment() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    let result = runtime.block_on(metal_auth::Auth::from_env());
    match result {
        Ok(_) => println!("AUTH_FROM_ENV_UNEXPECTED_OK"),
        Err(error) => println!("AUTH_FROM_ENV_ERR:{error:?}"),
    }
}

/// Child case: `Config::from_env` reads the process environment only, so the stray
/// `ARGON2_M_COST=100` in the working directory must not reach it.
#[test]
#[ignore = "invoked as an isolated child process by a_stray_dotenv_is_inert"]
fn child_config_from_env_ignores_dotenv() {
    match metal_auth::Config::from_env() {
        Ok(cfg) => println!("CONFIG_FROM_ENV_M_COST:{}", cfg.auth.argon2_m_cost),
        Err(error) => println!("CONFIG_FROM_ENV_ERR:{error:?}"),
    }
}

#[test]
fn a_stray_dotenv_is_inert() {
    let (dir, _guard) = isolated_dir_with_stray_dotenv();

    // 1. `Auth::new` with a valid Config fails on the unreachable database, proving the
    //    file's ARGON2_M_COST never reached process configuration.
    let constructed = child_output(&dir, "child_auth_new_uses_config_only", &[]);
    let output = combined(&constructed);
    assert!(
        output.contains("AUTH_NEW_ERR:DatabaseUnavailable"),
        "Auth::new must fail on the database, not on the stray .env; got: {output}"
    );

    // 2. The same invalid value in the real environment, through the one explicit env
    //    entry point, must be rejected as configuration.
    let from_env = child_output(
        &dir,
        "child_auth_from_env_reads_environment",
        &[
            ("DATABASE_URL", "postgres://localhost/test"),
            ("BASE_URL", "https://example.com"),
            ("ARGON2_M_COST", STRAY_ARGON2_COST),
        ],
    );
    let output = combined(&from_env);
    assert!(
        output.contains("AUTH_FROM_ENV_ERR:Config"),
        "Auth::from_env must validate the process environment; got: {output}"
    );

    // 3. `Config::from_env` must read only the real environment: the file's
    //    ARGON2_M_COST=100 is the only source of that key here, so loading it would
    //    either fail validation or leave cost 100 instead of the default.
    let config_from_env = child_output(
        &dir,
        "child_config_from_env_ignores_dotenv",
        &[
            ("DATABASE_URL", "postgres://localhost/test"),
            ("BASE_URL", "https://example.com"),
        ],
    );
    let output = combined(&config_from_env);
    let default_cost = metal_auth::AppConfig::default().argon2_m_cost;
    assert!(
        output.contains(&format!("CONFIG_FROM_ENV_M_COST:{default_cost}")),
        "Config::from_env must ignore the working directory's .env and keep \
         argon2_m_cost = {default_cost}; got: {output}"
    );
}
