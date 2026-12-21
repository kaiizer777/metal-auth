use std::sync::{Arc, Mutex};

use metal_auth::AppError;

// ─────────────────────────────────────────────────────────────────────────────
// Zero-leak Log Audit Subscriber
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct MemoryLogCapture {
    logs: Arc<Mutex<Vec<String>>>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for MemoryLogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = StringVisitor(String::new());
        event.record(&mut visitor);
        if let Ok(mut logs) = self.logs.lock() {
            logs.push(visitor.0);
        }
    }
}

struct StringVisitor(String);

impl tracing::field::Visit for StringVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}: {:?}; ", field.name(), value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push_str(&format!("{}: {}; ", field.name(), value));
    }
}

#[test]
fn test_security_zero_leak_log_audit() {
    use metal_auth::auth::{
        LoginRequest, LoginResponse, PasswordResetConfirmRequest, SignupRequest, VerifyEmailRequest,
    };
    use tracing_subscriber::layer::SubscriberExt;
    use uuid::Uuid;

    let capture = MemoryLogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let raw_secret = "super_secret_raw_token_xyz_123456789";
    let raw_password = "attacker_password_999";

    let signup_req = SignupRequest {
        email: "test_user@example.com".to_string(),
        password: raw_password.to_string(),
    };
    let login_req = LoginRequest {
        email: "test_user@example.com".to_string(),
        password: raw_password.to_string(),
    };
    let verify_email_req = VerifyEmailRequest {
        token: raw_secret.to_string(),
    };
    let reset_confirm_req = PasswordResetConfirmRequest {
        token: raw_secret.to_string(),
        new_password: raw_password.to_string(),
    };
    let login_resp_session = LoginResponse::with_token(Uuid::new_v4(), raw_secret);
    let login_resp_2fa = LoginResponse::two_factor_required(raw_secret);

    // Simulate an error event using tracing with secret-bearing DTOs
    tracing::warn!(
        user = "test_user@example.com",
        signup = ?signup_req,
        login = ?login_req,
        verify = ?verify_email_req,
        reset = ?reset_confirm_req,
        session = ?login_resp_session,
        two_fa = ?login_resp_2fa,
        error = %AppError::InvalidCredentials,
        "Authentication failed for user"
    );

    // Verify logs captured the event without containing un-redacted credentials
    let logs = capture.logs.lock().unwrap();
    let all_logs = logs.join("\n");
    assert!(!all_logs.contains(raw_secret));
    assert!(!all_logs.contains(raw_password));
    assert!(all_logs.contains("[redacted]"));
    assert!(all_logs.contains("Authentication failed for user"));
    assert!(all_logs.contains("SignupRequest"));
    assert!(all_logs.contains("LoginRequest"));
    assert!(all_logs.contains("VerifyEmailRequest"));
    assert!(all_logs.contains("PasswordResetConfirmRequest"));
    assert!(all_logs.contains("LoginResponse::Session"));
    assert!(all_logs.contains("LoginResponse::TwoFactorRequired"));
}

// ─────────────────────────────────────────────────────────────────────────────
// NoSQL Operator Injection Immunity (MongoDB)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "mongodb")]
mod mongo_security {
    use std::time::Duration;

    use chrono::Utc;
    use metal_auth::{DatabaseStore, MongoStore};
    use mongodb::{Client, bson::doc};
    use uuid::Uuid;

    use super::*;

    async fn get_mongo_store() -> Option<MongoStore> {
        dotenvy::dotenv().ok();
        let url = std::env::var("MONGODB_URI")
            .or_else(|_| std::env::var("MONGODB_URL"))
            .or_else(|_| std::env::var("MONGO_URL"))
            .or_else(|_| std::env::var("DATABASE_URL"))
            .unwrap_or_else(|_| panic!("MONGODB_URI unset for the mongo target"));
        if !url.starts_with("mongodb://") && !url.starts_with("mongodb+srv://") {
            panic!("MONGODB_URI must be a mongodb:// URL for the mongo target");
        }
        let db_name = std::env::var("MONGO_DATABASE")
            .or_else(|_| std::env::var("MONGODB_DATABASE"))
            .unwrap_or_else(|_| "metal_auth_test".to_string());
        let mut client_options = mongodb::options::ClientOptions::parse(&url)
            .await
            .expect("adapter_security(mongo): connect failed; a failure, not a skip");
        client_options.connect_timeout = Some(Duration::from_secs(3));
        client_options.server_selection_timeout = Some(Duration::from_secs(3));
        let client = Client::with_options(client_options)
            .expect("adapter_security(mongo): client build failed; a failure, not a skip");
        let db = client.database(&db_name);
        db.run_command(doc! { "ping": 1 })
            .await
            .expect("adapter_security(mongo): ping failed; a failure, not a skip");
        let hello_doc = db
            .run_command(doc! { "hello": 1 })
            .await
            .expect("adapter_security(mongo): hello failed; a failure, not a skip");
        let is_replica_set = hello_doc.contains_key("setName")
            || hello_doc
                .get_str("msg")
                .map(|m| m == "isdbgrid")
                .unwrap_or(false);
        metal_auth::db::mongo::indexes::ensure_indexes(&db)
            .await
            .expect("adapter_security(mongo): index creation failed; a failure, not a skip");
        Some(MongoStore::new(client, &db_name, is_replica_set, true))
    }

    #[test]
    fn test_nosql_operator_injection_payload_treated_as_literal() {
        let malicious_inputs = [
            "{\"$ne\": null}",
            "{\"$gt\": \"\"}",
            "{\"$regex\": \".*\"}",
            "{\"$where\": \"sleep(5000)\"}",
        ];

        for input in malicious_inputs {
            let filter = doc! { "email": input };
            // Document strictly stores string BSON type, NOT a subdocument with operators
            assert_eq!(filter.get_str("email").unwrap(), input);
            assert!(filter.get_document("email").is_err());
        }
    }

    #[tokio::test]
    async fn test_mongo_standalone_fails_closed_without_opt_in() {
        let client = Client::with_uri_str("mongodb://127.0.0.1:27017")
            .await
            .unwrap();
        // Disallow non-transactional standalone
        let store = MongoStore::new(client, "metal_auth_test", false, false);
        let res = store.begin().await;
        assert!(matches!(res, Err(AppError::TransactionNotSupported)));
    }

    #[tokio::test]
    async fn test_mongo_concurrent_totp_replay_barrier() {
        let Some(store) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_concurrent_totp_replay_barrier: MONGODB_URI not set");
            return;
        };

        let email = format!("mongo_barrier_{}@example.com", Uuid::new_v4());
        let user = store
            .users()
            .create_user(&email, "hash")
            .await
            .expect("create user");

        let code_hash = [55u8; 32];
        let mut handles = Vec::new();

        // 5 concurrent tasks submitting identical valid TOTP code
        for _ in 0..5 {
            let store_clone = store.clone();
            let user_id = user.id;
            handles.push(tokio::spawn(async move {
                store_clone
                    .totp()
                    .record_used_code(user_id, &code_hash)
                    .await
            }));
        }

        let mut success_count = 0;
        let mut replay_count = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(true) => success_count += 1,
                Err(AppError::TotpCodeReplayed) => replay_count += 1,
                other => panic!("unexpected outcome: {:?}", other),
            }
        }

        assert_eq!(success_count, 1, "exactly 1 submission must succeed");
        assert_eq!(
            replay_count, 4,
            "exactly 4 submissions must fail with TotpCodeReplayed"
        );

        let _ = store.users().delete_user(user.id).await;
    }

    #[tokio::test]
    async fn test_mongo_login_vs_password_reset_race() {
        let Some(store) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_login_vs_password_reset_race: MONGODB_URI not set");
            return;
        };

        let email = format!("mongo_race_{}@example.com", Uuid::new_v4());
        let user = store
            .users()
            .create_user(&email, "hash_v1")
            .await
            .expect("create user");

        // Mint 2FA challenge token before password reset
        let c_hash = [77u8; 32];
        store
            .totp()
            .create_two_factor_token(
                user.id,
                &c_hash,
                "cred_hash_old",
                Utc::now() + chrono::Duration::minutes(5),
            )
            .await
            .expect("create challenge token");

        // Execute password reset
        store
            .users()
            .update_password_hash(user.id, "hash_v2")
            .await
            .expect("update password");
        store
            .sessions()
            .delete_user_sessions(user.id)
            .await
            .expect("delete sessions");

        // Consume challenge token succeeds only once
        let first_consume = store
            .totp()
            .consume_two_factor_token(&c_hash)
            .await
            .unwrap();
        assert!(first_consume.is_some());

        // Replay of challenge token is strictly rejected
        let second_consume = store
            .totp()
            .consume_two_factor_token(&c_hash)
            .await
            .unwrap();
        assert!(second_consume.is_none());

        let _ = store.users().delete_user(user.id).await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SQL Injection Defense & Concurrency Barrier (MySQL)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "mysql")]
mod mysql_security {
    use std::time::Duration;

    use chrono::Utc;
    use metal_auth::{
        DatabaseStore, MySqlStore,
        db::{DbPoolOptions, init_mysql_pool_with_options},
    };
    use sqlx::MySqlPool;
    use uuid::Uuid;

    use super::*;

    async fn get_mysql_pool() -> Option<MySqlPool> {
        dotenvy::dotenv().ok();
        let url = std::env::var("MYSQL_DATABASE_URL")
            .or_else(|_| std::env::var("MYSQL_URL"))
            .or_else(|_| std::env::var("DATABASE_URL"))
            .unwrap_or_else(|_| panic!("MYSQL_DATABASE_URL unset for the mysql target"));
        if !url.starts_with("mysql://") {
            panic!("MYSQL_DATABASE_URL must be a mysql:// URL for the mysql target");
        }
        let opts = DbPoolOptions {
            max_connections: 10,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(3),
            max_retries: 1,
            ..Default::default()
        };
        let pool = init_mysql_pool_with_options(&url, opts)
            .await
            .expect("adapter_security(mysql): connect or migrate failed; a failure, not a skip");
        Some(pool)
    }

    #[tokio::test]
    async fn test_mysql_sql_injection_defense() {
        let Some(pool) = get_mysql_pool().await else {
            eprintln!("skipping test_mysql_sql_injection_defense: MYSQL_DATABASE_URL not set");
            return;
        };
        let store = MySqlStore::new(pool);

        // SQL injection payload attempting tautology and command injection
        let malicious_email = format!("attacker' OR '1'='1' -- {}", Uuid::new_v4());
        let user = store
            .users()
            .create_user(&malicious_email, "hash")
            .await
            .expect("create user with SQL injection payload in email");

        // Verify it was treated strictly as a literal string value (accounting for case normalization)
        assert_eq!(user.email, malicious_email.to_lowercase());

        let fetched = store
            .users()
            .get_user_by_email(&malicious_email)
            .await
            .expect("fetch by literal malicious email")
            .expect("user found");
        assert_eq!(fetched.id, user.id);
        assert_eq!(fetched.email, malicious_email.to_lowercase());

        let _ = store.users().delete_user(user.id).await;
    }

    #[tokio::test]
    async fn test_mysql_concurrent_totp_replay_barrier() {
        let Some(pool) = get_mysql_pool().await else {
            eprintln!(
                "skipping test_mysql_concurrent_totp_replay_barrier: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        let store = MySqlStore::new(pool);

        let email = format!("mysql_barrier_{}@example.com", Uuid::new_v4());
        let user = store
            .users()
            .create_user(&email, "hash")
            .await
            .expect("create user");

        let code_hash = [66u8; 32];
        let mut handles = Vec::new();

        // 5 concurrent tasks submitting identical valid TOTP code
        for _ in 0..5 {
            let store_clone = store.clone();
            let user_id = user.id;
            handles.push(tokio::spawn(async move {
                store_clone
                    .totp()
                    .record_used_code(user_id, &code_hash)
                    .await
            }));
        }

        let mut success_count = 0;
        let mut replay_count = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(true) => success_count += 1,
                Err(AppError::TotpCodeReplayed) => replay_count += 1,
                other => panic!("unexpected outcome: {:?}", other),
            }
        }

        assert_eq!(success_count, 1, "exactly 1 submission must succeed");
        assert_eq!(
            replay_count, 4,
            "exactly 4 submissions must fail with TotpCodeReplayed"
        );

        let _ = store.users().delete_user(user.id).await;
    }

    #[tokio::test]
    async fn test_mysql_login_vs_password_reset_race() {
        let Some(pool) = get_mysql_pool().await else {
            eprintln!(
                "skipping test_mysql_login_vs_password_reset_race: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        let store = MySqlStore::new(pool);

        let email = format!("mysql_race_{}@example.com", Uuid::new_v4());
        let user = store
            .users()
            .create_user(&email, "hash_v1")
            .await
            .expect("create user");

        // Mint 2FA challenge token before password reset
        let c_hash = [88u8; 32];
        store
            .totp()
            .create_two_factor_token(
                user.id,
                &c_hash,
                "cred_hash_old",
                Utc::now() + chrono::Duration::minutes(5),
            )
            .await
            .expect("create challenge token");

        // Execute password reset
        store
            .users()
            .update_password_hash(user.id, "hash_v2")
            .await
            .expect("update password");
        store
            .sessions()
            .delete_user_sessions(user.id)
            .await
            .expect("delete sessions");

        // Consume challenge token succeeds only once
        let first_consume = store
            .totp()
            .consume_two_factor_token(&c_hash)
            .await
            .unwrap();
        assert!(first_consume.is_some());

        // Replay of challenge token is strictly rejected
        let second_consume = store
            .totp()
            .consume_two_factor_token(&c_hash)
            .await
            .unwrap();
        assert!(second_consume.is_none());

        let _ = store.users().delete_user(user.id).await;
    }
}

#[cfg(feature = "axum")]
mod rendered_http_reply {
    use axum::body::to_bytes;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;
    use metal_auth::handler::HttpReply;
    use metal_auth::{AppError, ErrorCode, ErrorResponse};
    use serde_json::json;

    fn single_content_type(resp: &axum::response::Response) -> Option<&str> {
        let mut values = resp.headers().get_all(header::CONTENT_TYPE).iter();
        let first = values.next().and_then(|value| value.to_str().ok());
        if values.next().is_some() {
            return None;
        }
        first
    }

    #[tokio::test]
    async fn rendered_json_reply_has_single_application_json_content_type() {
        let reply = HttpReply::json(StatusCode::OK, &json!({"ok": true})).expect("json reply");
        let resp = reply.into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            single_content_type(&resp),
            Some("application/json"),
            "JSON reply must render exactly one Content-Type"
        );
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(parsed, json!({"ok": true}));
    }

    #[tokio::test]
    async fn rendered_reply_preserves_multiple_set_cookie_values() {
        let reply = HttpReply::json(StatusCode::OK, &json!({"ok": true}))
            .expect("json reply")
            .with_header(
                header::SET_COOKIE,
                HeaderValue::from_static("session=abc; Path=/; HttpOnly"),
            )
            .with_header(
                header::SET_COOKIE,
                HeaderValue::from_static("csrf_token=def; Path=/; SameSite=Strict"),
            );
        let resp = reply.into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        let cookies: Vec<&str> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(
            cookies,
            vec![
                "session=abc; Path=/; HttpOnly",
                "csrf_token=def; Path=/; SameSite=Strict",
            ]
        );
        assert_eq!(
            single_content_type(&resp),
            Some("application/json"),
            "multiple Set-Cookie values must not duplicate or drop Content-Type"
        );
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(parsed, json!({"ok": true}));
    }

    #[tokio::test]
    async fn rendered_empty_and_redirect_replies_have_no_spurious_content_type() {
        let empty = HttpReply::empty(StatusCode::NO_CONTENT).into_response();
        assert_eq!(empty.status(), StatusCode::NO_CONTENT);
        assert!(
            empty.headers().get(header::CONTENT_TYPE).is_none(),
            "empty reply must not gain Content-Type"
        );
        let bytes = to_bytes(empty.into_body(), usize::MAX)
            .await
            .expect("empty body bytes");
        assert!(bytes.is_empty());

        let redirect = HttpReply::redirect(StatusCode::FOUND, HeaderValue::from_static("/next"))
            .into_response();
        assert_eq!(redirect.status(), StatusCode::FOUND);
        let locations: Vec<&str> = redirect
            .headers()
            .get_all(header::LOCATION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(locations, vec!["/next"]);
        assert!(
            redirect.headers().get(header::CONTENT_TYPE).is_none(),
            "redirect reply must not gain Content-Type"
        );
        let bytes = to_bytes(redirect.into_body(), usize::MAX)
            .await
            .expect("redirect body bytes");
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn rendered_app_error_has_single_json_content_type_and_challenge() {
        let resp = AppError::SessionNotFound.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(single_content_type(&resp), Some("application/json"));
        let mut challenges = resp.headers().get_all(header::WWW_AUTHENTICATE).iter();
        assert_eq!(
            challenges.next().and_then(|value| value.to_str().ok()),
            Some(r#"Bearer realm="metal-auth", error="invalid_token""#)
        );
        assert!(challenges.next().is_none());
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("error body bytes");
        let error: ErrorResponse = serde_json::from_slice(&bytes).expect("error envelope");
        assert_eq!(error.code, ErrorCode::SessionNotFound);
        assert_eq!(error.message, "Session is invalid or has expired");

        let resp = AppError::Unauthenticated.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(single_content_type(&resp), Some("application/json"));
        assert!(
            resp.headers().get(header::WWW_AUTHENTICATE).is_none(),
            "non-session 401 must carry no Bearer challenge"
        );
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("error body bytes");
        let error: ErrorResponse = serde_json::from_slice(&bytes).expect("error envelope");
        assert_eq!(error.code, ErrorCode::Unauthenticated);
        assert_eq!(error.message, "Authentication required");
    }
}
