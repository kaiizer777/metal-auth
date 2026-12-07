use metal_auth::{AppError, Auth, Config};

#[tokio::test]
async fn test_auth_new_fails_on_invalid_auth_env_config() {
    // SAFETY: Dedicated test binary process with no concurrent test threads mutating env
    unsafe {
        std::env::set_var("ARGON2_M_COST", "100");
    }

    let cfg = Config {
        database_url: "postgres://localhost/test".into(),
        backend: metal_auth::DatabaseBackend::Postgres,
        mongo: None,
        port: 3000,
        allowed_origins: vec![],
        allowed_methods: vec![],
        allowed_headers: vec![],
        max_connections: 2,
        min_connections: 1,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: std::time::Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: std::time::Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: std::time::Duration::from_secs(1),
        outbox_max_backoff: std::time::Duration::from_secs(300),
        outbox_sent_retention: std::time::Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        rate_limit: metal_auth::RateLimitConfig::default(),
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig::default(),
        auth: Default::default(),
        trust_proxy_hops: 0,
    };

    let res = Auth::new(cfg).await;

    // SAFETY: Restore environment
    unsafe {
        std::env::remove_var("ARGON2_M_COST");
    }

    assert!(matches!(res, Err(AppError::Config(_))));
}
