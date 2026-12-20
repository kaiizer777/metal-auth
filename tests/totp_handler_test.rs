mod common;

use axum::http::{HeaderMap, Method, StatusCode, header};
use common::*;
use metal_auth::{AppConfig, ErrorCode};
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

// ─── Enrollment ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn enroll_requires_auth() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let resp = app.post_json("/auth/totp/enroll", json!({})).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enroll_requires_exactly_one_proof() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let ip = dynamic_ip();

    // More malformed bodies than the enrollment budget: rejection must happen before the
    // limiter is consulted, so none of them may come back as 429.
    let attempts = app.state.config.totp.rate_limit_user_max_attempts + 1;
    for _ in 0..attempts {
        for body in [
            json!({}),
            json!({ "password": "" }),
            json!({ "totp_code": "" }),
            json!({ "password": password, "totp_code": "000000" }),
        ] {
            let resp = app
                .dispatch(session_request(
                    &app,
                    Method::POST,
                    "/auth/totp/enroll",
                    body,
                    &session,
                    &ip,
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(resp.error_code(), Some(ErrorCode::ValidationError));
        }
    }

    let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(app.pool())
        .await
        .expect("user row");
    let secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_secrets WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(app.pool())
        .await
        .expect("totp secrets count");
    assert_eq!(secrets, 0, "a malformed proof must not rotate a secret");
}

#[tokio::test]
async fn enroll_rejects_wrong_password() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": dynamic_password() }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));

    let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(app.pool())
        .await
        .expect("user row");
    let secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_secrets WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(app.pool())
        .await
        .expect("totp secrets count");
    assert_eq!(secrets, 0, "a rejected proof must not rotate a secret");
}

#[tokio::test]
async fn enroll_rejects_an_oauth_only_account_as_invalid_credentials() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    // OAuth-provisioned accounts carry a hash Argon2 cannot parse: the proof must map it
    // to InvalidCredentials instead of surfacing a 500.
    sqlx::query("UPDATE users SET password_hash = '$unusable$oauth$test' WHERE email = $1")
        .bind(&email)
        .execute(app.pool())
        .await
        .expect("make the password unusable");

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));
}

#[tokio::test]
async fn enroll_rejects_a_totp_code_proof_without_spending_the_budget() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let ip = dynamic_ip();

    // More code proofs than the enrollment budget: if the rejection ran after the limiter,
    // one of these would come back 429 instead of the validation error.
    let attempts = app.state.config.totp.rate_limit_user_max_attempts + 1;
    for _ in 0..attempts {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/totp/enroll",
                json!({ "totp_code": "123456" }),
                &session,
                &ip,
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.error_code(), Some(ErrorCode::ValidationError));
    }

    // The untouched budget still admits a password-authorised enrollment.
    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &ip,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
}

#[tokio::test]
async fn enroll_rejects_unverified_email() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    sqlx::query("UPDATE users SET email_verified = false WHERE email = $1")
        .bind(&email)
        .execute(app.pool())
        .await
        .expect("unverify email");

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::EmailNotVerified));

    let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(app.pool())
        .await
        .expect("user row");
    let secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_secrets WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(app.pool())
        .await
        .expect("totp secrets count");
    assert_eq!(
        secrets, 0,
        "an unverified enrollment must not create a secret row"
    );
}

#[tokio::test]
async fn enroll_returns_secret_uri_and_ten_backup_codes() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert!(
        resp.json["secret_base32"]
            .as_str()
            .is_some_and(|secret| !secret.is_empty())
    );
    assert!(
        resp.json["otpauth_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("otpauth://totp/"))
    );
    let backup_codes = resp.json["backup_codes"]
        .as_array()
        .expect("backup_codes array");
    assert_eq!(backup_codes.len(), 10);
    let distinct: std::collections::HashSet<&str> = backup_codes
        .iter()
        .map(|code| code.as_str().expect("backup code string"))
        .collect();
    assert_eq!(distinct.len(), 10, "backup codes must be distinct");
    assert!(
        distinct.iter().all(|code| !code.is_empty()),
        "backup codes must not be empty"
    );
}

#[tokio::test]
async fn enroll_rejects_already_enabled() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (_email, password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpAlreadyEnabled));
}

#[tokio::test]
async fn enroll_rate_limits_the_user_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_user_max_attempts = 3;
    })
    .await
    else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;

    for attempt in 0..3 {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/totp/enroll",
                json!({ "password": password }),
                &session,
                &dynamic_ip(),
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "attempt {attempt}: {resp:?}");
    }

    let rejected = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rejected.error_code(),
        Some(ErrorCode::TotpRateLimitExceeded)
    );
    let retry_after: u64 = rejected
        .header("retry-after")
        .expect("a 429 must advertise Retry-After")
        .parse()
        .expect("Retry-After is whole seconds");
    assert!((1..=app.state.config.totp.rate_limit_window_secs).contains(&retry_after));
}

#[tokio::test]
async fn enroll_rate_limits_the_ip_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_ip_max_attempts = 3;
    })
    .await
    else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let ip = dynamic_ip();

    for attempt in 0..3 {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/totp/enroll",
                json!({ "password": password }),
                &session,
                &ip,
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "attempt {attempt}: {resp:?}");
    }

    let rejected = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/enroll",
            json!({ "password": password }),
            &session,
            &ip,
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rejected.error_code(),
        Some(ErrorCode::TotpRateLimitExceeded)
    );
}

// ─── Confirmation ────────────────────────────────────────────────────────────

#[tokio::test]
async fn confirm_requires_auth() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let resp = app
        .post_json("/auth/totp/confirm", json!({ "code": "000000" }))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn confirm_rejects_invalid_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let enrollment = enroll(&app, &session, &dynamic_ip(), &password).await;
    let secret = enrollment["secret_base32"].as_str().expect("secret");
    let code = invalid_totp_code(secret);

    let resp = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/confirm",
            json!({ "code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
}

#[tokio::test]
async fn confirm_enables_totp_and_rejects_repeat() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let enrollment = enroll(&app, &session, &dynamic_ip(), &password).await;
    let secret = enrollment["secret_base32"].as_str().expect("secret");

    let first = confirm(&app, &session, secret, &dynamic_ip()).await;
    assert_eq!(first.status(), StatusCode::OK, "body: {}", first.body_str);
    assert_eq!(first.json["message"], json!("totp confirmed"));

    let second = confirm(&app, &session, secret, &dynamic_ip()).await;
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(second.error_code(), Some(ErrorCode::TotpAlreadyEnabled));
}

#[tokio::test]
async fn confirm_rate_limits_its_own_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let enrollment = enroll(&app, &session, &dynamic_ip(), &password).await;
    let code = invalid_totp_code(enrollment["secret_base32"].as_str().expect("secret"));
    let ip = dynamic_ip();

    let mut rejected_codes = 0u32;
    let mut tripped = false;
    for _ in 0..6 {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/totp/confirm",
                json!({ "code": code }),
                &session,
                &ip,
            ))
            .await;
        match resp.status() {
            StatusCode::BAD_REQUEST => {
                assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
                rejected_codes += 1;
            }
            StatusCode::TOO_MANY_REQUESTS => {
                assert_eq!(resp.error_code(), Some(ErrorCode::TotpRateLimitExceeded));
                tripped = true;
                break;
            }
            other => panic!("unexpected {other}: {}", resp.body_str),
        }
    }

    assert!(tripped, "the user budget must trip within six attempts");
    assert_eq!(
        rejected_codes, app.state.config.totp.rate_limit_user_max_attempts,
        "confirm has its own budget, so the enrollment attempt it just spent is not charged"
    );
}

#[tokio::test]
async fn confirm_does_not_spend_the_enrollment_budget() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };
    let max = app.state.config.totp.rate_limit_user_max_attempts;

    // An enrollment reroll loop spends the whole enrollment budget...
    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let ip = dynamic_ip();
    // Each reroll replaces the pending secret, so the last response is the one under test.
    let mut enrollment = enroll(&app, &session, &ip, &password).await;
    for _ in 1..max {
        enrollment = enroll(&app, &session, &ip, &password).await;
    }
    let code = invalid_totp_code(enrollment["secret_base32"].as_str().expect("secret"));

    // ...and the first code check still reaches the verifier instead of a 429.
    let confirm_response = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/confirm",
            json!({ "code": code }),
            &session,
            &ip,
        ))
        .await;
    assert_eq!(
        confirm_response.status(),
        StatusCode::BAD_REQUEST,
        "a spent enrollment budget must not reject confirmation: {}",
        confirm_response.body_str
    );
    assert_eq!(
        confirm_response.error_code(),
        Some(ErrorCode::TotpCodeInvalid)
    );

    // The mirror: a spent confirmation budget leaves enrollment its own attempts.
    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;
    let ip = dynamic_ip();
    let enrollment = enroll(&app, &session, &ip, &password).await;
    let code = invalid_totp_code(enrollment["secret_base32"].as_str().expect("secret"));
    for _ in 0..max {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::POST,
                "/auth/totp/confirm",
                json!({ "code": code }),
                &session,
                &ip,
            ))
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "body: {}",
            resp.body_str
        );
    }
    let tripped = app
        .dispatch(session_request(
            &app,
            Method::POST,
            "/auth/totp/confirm",
            json!({ "code": code }),
            &session,
            &ip,
        ))
        .await;
    assert_eq!(
        tripped.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the confirmation budget must still trip"
    );
    enroll(&app, &session, &ip, &password).await;
}

// ─── CSRF (R15) ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn protected_routes_reject_missing_csrf_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password) = create_verified_user(&app).await;
    let session = login(&app, &email, &password).await;

    for (method, uri) in [
        (Method::POST, "/auth/totp/enroll"),
        (Method::POST, "/auth/totp/confirm"),
        (Method::DELETE, "/auth/totp"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!(
                "{}={}; csrf_token={}",
                app.state.config.session.cookie_name, session.sid, session.csrf
            )
            .parse()
            .expect("valid cookie header"),
        );
        let req = json_request_with_headers(method, uri, json!({}), headers);
        let resp = app.dispatch(req).await;

        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{uri} must be CSRF protected"
        );
        assert_eq!(resp.error_code(), Some(ErrorCode::CsrfTokenMissing));
    }
}

#[tokio::test]
async fn verify_and_backup_ignore_an_ambient_session_cookie() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, backup_codes, session) = enabled_user(&app, &dynamic_ip()).await;
    let cookie_name = app.state.config.session.cookie_name.clone();
    let cookie = format!(
        "{}={}; csrf_token={}",
        cookie_name, session.sid, session.csrf
    );

    // Deliberately no `x-csrf-token`: the CSRF middleware would reject a two-of-three
    // request, so a 200 proves these routes stay outside the protected router.
    let token = challenge(&app, &email, &password).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie header"));
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "challenge_token": token, "code": next_totp_code(&secret) }),
        headers,
    );
    let verify = app.dispatch(req).await;
    assert_eq!(
        verify.status(),
        StatusCode::OK,
        "verify must stay outside CSRF: {}",
        verify.body_str
    );

    let token = challenge(&app, &email, &password).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie header"));
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/backup",
        json!({ "challenge_token": token, "code": backup_codes[0].clone() }),
        headers,
    );
    let backup = app.dispatch(req).await;
    assert_eq!(
        backup.status(),
        StatusCode::OK,
        "backup must stay outside CSRF: {}",
        backup.body_str
    );
}

#[tokio::test]
async fn verify_redeems_the_challenge_cookie_and_clears_it_when_terminal() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;
    let cookie = format!("totp_challenge={token}");

    // A wrong code is retryable: the cookie must survive so the user can try again.
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie header"));
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "code": invalid_totp_code(&secret) }),
        headers,
    );
    let retry = app.dispatch(req).await;
    assert_eq!(
        retry.status(),
        StatusCode::BAD_REQUEST,
        "{}",
        retry.body_str
    );
    assert!(
        extract_cookie_header_string(&retry.headers, "totp_challenge").is_none(),
        "a retryable rejection must keep the challenge cookie"
    );

    // Success consumes the token and clears the cookie.
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie header"));
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "code": next_totp_code(&secret) }),
        headers,
    );
    let redeemed = app.dispatch(req).await;
    assert_eq!(
        redeemed.status(),
        StatusCode::OK,
        "cookie-borne challenge must redeem: {}",
        redeemed.body_str
    );
    let cleared = extract_cookie_header_string(&redeemed.headers, "totp_challenge")
        .expect("cleared challenge cookie");
    assert!(cleared.contains("Max-Age=0"), "must expire: {cleared}");

    // A dead token is terminal: 401 and the cookie is cleared too.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("totp_challenge={}", "00".repeat(32))
            .parse()
            .expect("cookie header"),
    );
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "code": next_totp_code(&secret) }),
        headers,
    );
    let dead = app.dispatch(req).await;
    assert_eq!(dead.status(), StatusCode::UNAUTHORIZED);
    assert!(
        extract_cookie_header_string(&dead.headers, "totp_challenge").is_some(),
        "a terminal rejection must clear the challenge cookie"
    );
}

#[tokio::test]
async fn verify_with_an_ambient_cookie_reaches_the_code_check() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, session) = enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;
    let code = invalid_totp_code(&secret);

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!(
            "{}={}; csrf_token={}",
            app.state.config.session.cookie_name, session.sid, session.csrf
        )
        .parse()
        .expect("cookie header"),
    );
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "challenge_token": token, "code": code }),
        headers,
    );
    let resp = app.dispatch(req).await;

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "body: {}",
        resp.body_str
    );
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
}

// ─── Verification ────────────────────────────────────────────────────────────

#[tokio::test]
async fn verify_issues_a_working_session() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;

    let resp = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": next_totp_code(&secret) }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert!(resp.json["user_id"].is_string());

    let cookie_name = app.state.config.session.cookie_name.clone();
    let sid = extract_cookie_val(&resp.headers, &cookie_name).expect("session cookie");
    let sid_header =
        extract_cookie_header_string(&resp.headers, &cookie_name).expect("session Set-Cookie");
    assert!(sid_header.contains("HttpOnly"));
    assert!(sid_header.contains("SameSite=Lax"));
    assert!(sid_header.contains("Path=/"));

    let csrf_header =
        extract_cookie_header_string(&resp.headers, "csrf_token").expect("csrf Set-Cookie");
    assert!(!csrf_header.contains("HttpOnly"));
    assert!(csrf_header.contains("SameSite=Strict"));

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("{cookie_name}={sid}")
            .parse()
            .expect("cookie header"),
    );
    let session_resp = app
        .dispatch(empty_request_with_headers(
            Method::GET,
            "/auth/session",
            headers,
        ))
        .await;
    assert_eq!(
        session_resp.status(),
        StatusCode::OK,
        "body: {}",
        session_resp.body_str
    );
    assert_eq!(
        session_resp.json["session_id"]
            .as_str()
            .expect("session id")
            .len(),
        64
    );
}

#[tokio::test]
async fn verify_issues_a_bearer_token_without_cookies() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;

    let mut headers = HeaderMap::new();
    headers.insert("x-auth-type", "bearer".parse().expect("bearer header"));
    let req = json_request_with_headers(
        Method::POST,
        "/auth/totp/verify",
        json!({ "challenge_token": token, "code": next_totp_code(&secret) }),
        headers,
    );
    let resp = app.dispatch(req).await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert!(resp.json["user_id"].is_string());
    assert!(
        !resp.headers.contains_key(header::SET_COOKIE),
        "a bearer verify must not set cookies"
    );
    let raw_token = resp.json["token"].as_str().expect("bearer token");

    let mut bearer = HeaderMap::new();
    bearer.insert(
        header::AUTHORIZATION,
        format!("Bearer {raw_token}")
            .parse()
            .expect("authorization header"),
    );
    let session = app
        .dispatch(empty_request_with_headers(
            Method::GET,
            "/auth/session",
            bearer,
        ))
        .await;
    assert_eq!(
        session.status(),
        StatusCode::OK,
        "body: {}",
        session.body_str
    );
    assert_eq!(session.json["session_type"], json!("bearer"));
}

#[tokio::test]
async fn verify_rejects_unknown_challenge_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let resp = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": "00".repeat(32), "code": "000000" }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::TwoFactorTokenInvalid));
}

#[tokio::test]
async fn verify_rejects_invalid_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;
    let code = invalid_totp_code(&secret);

    let resp = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
}

#[tokio::test]
async fn verify_rejects_replayed_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let first_token = challenge(&app, &email, &password).await;

    // Valid across the acceptance window, and the replay hash is code-keyed.
    let code = code_at(
        &secret,
        metal_auth::totp::crypto::current_totp_counter() + 1,
    );

    let first = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": first_token, "code": code }),
        )
        .await;
    assert_eq!(first.status(), StatusCode::OK, "body: {}", first.body_str);

    // A challenge is single-live, so the replay attempt needs a freshly minted one.
    let second_token = challenge(&app, &email, &password).await;
    let second = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": second_token, "code": code }),
        )
        .await;

    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    assert_eq!(second.error_code(), Some(ErrorCode::TotpCodeReplayed));
}

#[tokio::test]
async fn failed_session_issue_leaves_the_totp_code_unspent() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_ip_max_attempts = 10;
        cfg.totp.rate_limit_user_max_attempts = 10;
    })
    .await
    else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;
    let token = challenge(&app, &email, &password).await;
    let code = next_totp_code(&secret);

    let injection = reject_session_inserts_for(app.pool(), user_id).await;
    let failed = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;
    injection.disarm().await;

    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "body: {}",
        failed.body_str
    );
    assert_eq!(
        used_code_rows_for(app.pool(), user_id, &code).await,
        0,
        "the proof's replay row must roll back with the failed session"
    );
    assert_eq!(
        used_code_rows(app.pool(), user_id).await,
        1,
        "only the enrolment tombstone remains"
    );
    assert_eq!(
        count_sessions_for_user(app.pool(), user_id).await,
        1,
        "the failed redemption must not commit a session"
    );

    let retry = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "the code and challenge must stay usable: {}",
        retry.body_str
    );
}

#[tokio::test]
async fn verify_rate_limits_ip_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let ip = dynamic_ip();
    let mut last_status = StatusCode::OK;
    let mut retry_after = None;
    for _ in 0..11 {
        let resp = app
            .post_json_with_ip(
                "/auth/totp/verify",
                json!({ "challenge_token": "00".repeat(32), "code": "000000" }),
                &ip,
            )
            .await;
        last_status = resp.status();
        if last_status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(resp.error_code(), Some(ErrorCode::TotpRateLimitExceeded));
            retry_after = resp.header("retry-after").map(str::to_string);
        }
    }

    assert_eq!(
        last_status,
        StatusCode::TOO_MANY_REQUESTS,
        "the 11th attempt from one IP must trip `totp:ip`"
    );
    let retry_after: u64 = retry_after
        .expect("a 429 must advertise Retry-After")
        .parse()
        .expect("Retry-After is whole seconds");
    assert!(
        (1..=app.state.config.totp.rate_limit_window_secs).contains(&retry_after),
        "Retry-After must stay inside the configured window"
    );
}

#[tokio::test]
async fn verify_rate_limits_user_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;
    let code = invalid_totp_code(&secret);

    // Enrollment spends only the `totp:enroll:*` dimensions, so the whole user budget is
    // available to verification; a fresh IP per attempt keeps the dimensions isolated.
    let mut rejected_codes = 0;
    let mut tripped = None;
    for _ in 0..6 {
        let resp = app
            .post_json_with_ip(
                "/auth/totp/verify",
                json!({ "challenge_token": token, "code": code }),
                &dynamic_ip(),
            )
            .await;
        match resp.status() {
            StatusCode::BAD_REQUEST => {
                assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
                rejected_codes += 1;
            }
            StatusCode::TOO_MANY_REQUESTS => {
                assert_eq!(resp.error_code(), Some(ErrorCode::TotpRateLimitExceeded));
                let retry_after: u64 = resp
                    .header("retry-after")
                    .expect("a 429 must advertise Retry-After")
                    .parse()
                    .expect("Retry-After is whole seconds");
                assert!(
                    (1..=app.state.config.totp.rate_limit_window_secs).contains(&retry_after),
                    "Retry-After must stay inside the configured window"
                );
                tripped = Some(());
                break;
            }
            other => panic!("unexpected {other}: {}", resp.body_str),
        }
    }

    assert!(
        tripped.is_some(),
        "the user budget must trip within six attempts"
    );
    assert_eq!(
        rejected_codes, app.state.config.totp.rate_limit_user_max_attempts,
        "enrollment uses its own dimension, so verify must admit the whole user budget"
    );
}

#[tokio::test]
async fn verify_checks_ip_before_the_token_and_keeps_dimensions_separate() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;
    let ip = dynamic_ip();
    let code = invalid_totp_code(&secret);

    for attempt in 0..11 {
        let resp = app
            .post_json_with_ip(
                "/auth/totp/verify",
                json!({ "challenge_token": "00".repeat(32), "code": "000000" }),
                &ip,
            )
            .await;
        let expected = if attempt < 10 {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(
            resp.status(),
            expected,
            "attempt {attempt}: {}",
            resp.body_str
        );
    }

    // IP check precedes token validation: an unparsable token from an exhausted IP is
    // still a 429, not a 401.
    let resp = app
        .post_json_with_ip(
            "/auth/totp/verify",
            json!({ "challenge_token": "00".repeat(32), "code": "000000" }),
            &ip,
        )
        .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // A valid challenge from the exhausted IP is rejected without being consumed.
    let resp = app
        .post_json_with_ip(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
            &ip,
        )
        .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Same token, fresh IP: not consumed by the IP rejection, and the user budget was
    // not charged by those rejections either (a 429 here would prove cross-consumption).
    let resp = app
        .post_json_with_ip(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "body: {}",
        resp.body_str
    );
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));
}

// ─── Backup codes ────────────────────────────────────────────────────────────

#[tokio::test]
async fn backup_issues_a_working_session_and_consumes_the_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, _secret, backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let code = backup_codes[0].clone();
    let token = challenge(&app, &email, &password).await;

    let resp = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    let cookie_name = app.state.config.session.cookie_name.clone();
    let sid = extract_cookie_val(&resp.headers, &cookie_name).expect("session cookie");

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("{cookie_name}={sid}")
            .parse()
            .expect("cookie header"),
    );
    let session_resp = app
        .dispatch(empty_request_with_headers(
            Method::GET,
            "/auth/session",
            headers,
        ))
        .await;
    assert_eq!(session_resp.status(), StatusCode::OK);

    let second_token = challenge(&app, &email, &password).await;
    let reuse = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": second_token, "code": code }),
        )
        .await;
    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
    assert_eq!(reuse.error_code(), Some(ErrorCode::TotpBackupCodeInvalid));
}

#[tokio::test]
async fn backup_rejects_unknown_challenge_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let resp = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": "00".repeat(32), "code": "AAAAAAAAAAAAAAAA" }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::TwoFactorTokenInvalid));
}

#[tokio::test]
async fn backup_rejects_unknown_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, _secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let token = challenge(&app, &email, &password).await;

    let resp = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": token, "code": "AAAAAAAAAAAAAAAA" }),
        )
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpBackupCodeInvalid));
}

#[tokio::test]
async fn failed_session_issue_leaves_the_backup_code_unspent() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_ip_max_attempts = 10;
        cfg.totp.rate_limit_user_max_attempts = 10;
    })
    .await
    else {
        return;
    };

    let (email, password, _secret, backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;
    let code = backup_codes[0].clone();
    let token = challenge(&app, &email, &password).await;

    let injection = reject_session_inserts_for(app.pool(), user_id).await;
    let failed = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;
    injection.disarm().await;

    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "body: {}",
        failed.body_str
    );
    assert_eq!(
        stored_backup_code_count(app.pool(), user_id).await,
        10,
        "a single-use code must never be spent without a session"
    );
    assert_eq!(
        count_sessions_for_user(app.pool(), user_id).await,
        1,
        "the failed redemption must not commit a session"
    );

    let retry = app
        .post_json(
            "/auth/totp/backup",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "the backup code and challenge must stay usable: {}",
        retry.body_str
    );
}

// ─── Disable ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn disable_requires_auth() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let req = json_request(Method::DELETE, "/auth/totp", json!({}));
    let resp = app.dispatch(req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn disable_requires_exactly_one_proof() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (_email, password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;

    // More malformed bodies than the user budget: rejection must happen before the
    // limiter is consulted, so none of them may come back as 429.
    let attempts = app.state.config.totp.rate_limit_user_max_attempts + 1;
    for _ in 0..attempts {
        for body in [
            json!({}),
            json!({ "password": "" }),
            json!({ "password": password, "totp_code": "000000" }),
        ] {
            let resp = app
                .dispatch(session_request(
                    &app,
                    Method::DELETE,
                    "/auth/totp",
                    body,
                    &session,
                    &dynamic_ip(),
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(resp.error_code(), Some(ErrorCode::ValidationError));
        }
    }
}

#[tokio::test]
async fn disable_rejects_wrong_password() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (_email, _password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "password": dynamic_password() }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));
}

#[tokio::test]
async fn disable_rate_limits_the_user_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_user_max_attempts = 3;
    })
    .await
    else {
        return;
    };

    let (_email, _password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;

    for attempt in 0..3 {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::DELETE,
                "/auth/totp",
                json!({ "password": dynamic_password() }),
                &session,
                &dynamic_ip(),
            ))
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {resp:?}"
        );
        assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));
    }

    let rejected = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "password": dynamic_password() }),
            &session,
            &dynamic_ip(),
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rejected.error_code(),
        Some(ErrorCode::TotpRateLimitExceeded)
    );
    let retry_after: u64 = rejected
        .header("retry-after")
        .expect("a 429 must advertise Retry-After")
        .parse()
        .expect("Retry-After is whole seconds");
    assert!((1..=app.state.config.totp.rate_limit_window_secs).contains(&retry_after));
}

#[tokio::test]
async fn disable_rate_limits_the_ip_dimension() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_ip_max_attempts = 3;
    })
    .await
    else {
        return;
    };

    let (_email, _password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;
    let ip = dynamic_ip();

    for attempt in 0..3 {
        let resp = app
            .dispatch(session_request(
                &app,
                Method::DELETE,
                "/auth/totp",
                json!({ "password": dynamic_password() }),
                &session,
                &ip,
            ))
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {resp:?}"
        );
        assert_eq!(resp.error_code(), Some(ErrorCode::InvalidCredentials));
    }

    let rejected = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "password": dynamic_password() }),
            &session,
            &ip,
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rejected.error_code(),
        Some(ErrorCode::TotpRateLimitExceeded)
    );
    let retry_after: u64 = rejected
        .header("retry-after")
        .expect("a 429 must advertise Retry-After")
        .parse()
        .expect("Retry-After is whole seconds");
    assert!((1..=app.state.config.totp.rate_limit_window_secs).contains(&retry_after));
}

#[tokio::test]
async fn disable_rejects_wrong_totp_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, session) = enabled_user(&app, &dynamic_ip()).await;
    // Three steps ahead of the ±1 acceptance window: never a valid code.
    let wrong_code = code_at(
        &secret,
        metal_auth::totp::crypto::current_totp_counter() + 3,
    );

    let resp = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "totp_code": wrong_code }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.error_code(), Some(ErrorCode::TotpCodeInvalid));

    let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(app.pool())
        .await
        .expect("user row");
    let secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_secrets WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(app.pool())
        .await
        .expect("totp secrets count");
    assert_eq!(secrets, 1, "a rejected code must leave 2FA enabled");

    let login_resp = app
        .post_json(
            "/auth/login",
            json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    assert_eq!(login_resp.json["two_factor_required"], json!(true));
}

#[tokio::test]
async fn login_without_a_mintable_challenge_reports_authentication_unavailable() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, _secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;
    let sessions_before = count_sessions_for_user(app.pool(), user_id).await;
    let prior_token = challenge(&app, &email, &password).await;

    let injection = reject_challenge_inserts_for(app.pool(), user_id).await;
    let refused = app
        .post_json(
            "/auth/login",
            json!({ "email": email, "password": password }),
        )
        .await;
    injection.disarm().await;

    assert_eq!(
        refused.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a login that cannot mint a challenge is a server fault: {}",
        refused.body_str
    );
    assert_eq!(refused.error_code(), Some(ErrorCode::TwoFactorUnavailable));
    assert!(
        refused.header("set-cookie").is_none(),
        "a refused challenge must not carry a session cookie"
    );
    assert_eq!(
        count_sessions_for_user(app.pool(), user_id).await,
        sessions_before,
        "the refused login must not mint a session"
    );
    assert_eq!(
        app.state
            .totp_service
            .validate_two_factor_token(&prior_token)
            .await
            .expect("the prior challenge survives a failed re-mint"),
        user_id
    );
}

#[tokio::test]
async fn disable_with_password_drops_the_login_challenge() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "password": password }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);
    assert_eq!(
        resp.json["message"],
        json!("two-factor authentication disabled")
    );

    let login_resp = app
        .post_json(
            "/auth/login",
            json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    assert!(login_resp.json.get("two_factor_required").is_none());
    assert!(login_resp.json["user_id"].is_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_disable_does_not_deadlock_with_the_login_gate() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, _secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(app.pool())
        .await
        .expect("user row");

    // T1: the login gate's order — factor row `FOR SHARE`, then the users row.
    let pool = app.pool().clone();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<i32>();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let gate = tokio::spawn(async move {
        let mut transaction = pool.begin().await.expect("gate transaction");
        sqlx::query("SELECT enabled FROM totp_secrets WHERE user_id = $1 FOR SHARE")
            .bind(user_id)
            .execute(&mut *transaction)
            .await
            .expect("gate holds the factor row");
        let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *transaction)
            .await
            .expect("gate backend");
        locked_tx.send(gate_pid).expect("signal the factor lock");
        go_rx.await.expect("gate release");
        let users_row = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *transaction)
            .await;
        transaction.commit().await.expect("gate commit");
        users_row.map(|_| ())
    });
    let gate_pid = locked_rx.await.expect("gate ready");

    // T2: the password-authorized disable, while the gate holds the factor row.
    let disable_app = app.clone();
    let disable = tokio::spawn(async move {
        disable_app
            .dispatch(session_request(
                &disable_app,
                Method::DELETE,
                "/auth/totp",
                json!({ "password": password }),
                &session,
                &dynamic_ip(),
            ))
            .await
    });

    // Password verification runs before the disable opens its transaction, so elapsed time
    // proves nothing: wait for it to hold the advisory lock and block on the gate's row lock.
    let parked = disable_parked_on_the_gate_lock(app.pool(), user_id, gate_pid).await;
    assert!(
        !disable.is_finished(),
        "the disable must wait on the factor row the gate holds"
    );
    // The discriminator: with the factor row taken first this succeeds; with the users row
    // first the parked disable already holds it.
    let users_row_free = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(user_id)
        .execute(app.pool())
        .await;

    go_tx.send(()).expect("release the gate");
    let gate_result = tokio::time::timeout(std::time::Duration::from_secs(10), gate)
        .await
        .expect("the login gate must not deadlock")
        .expect("gate join");
    let response = tokio::time::timeout(std::time::Duration::from_secs(10), disable)
        .await
        .expect("the disable must finish, not deadlock")
        .expect("disable join");

    assert!(
        parked,
        "the disable never parked on the factor row the gate holds"
    );
    assert!(
        users_row_free.is_ok(),
        "the disable must not hold the users row before the factor row: {users_row_free:?}"
    );
    gate_result.expect("the login gate must take the users row and commit");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "body: {}",
        response.body_str
    );
    assert!(!totp_enabled(app.pool(), user_id).await);
}

#[tokio::test]
async fn disable_with_totp_code() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, session) = enabled_user(&app, &dynamic_ip()).await;

    let resp = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "totp_code": next_totp_code(&secret) }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(resp.status(), StatusCode::OK, "body: {}", resp.body_str);

    let login_resp = app
        .post_json(
            "/auth/login",
            json!({ "email": email, "password": password }),
        )
        .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    assert!(login_resp.json.get("two_factor_required").is_none());
}

#[tokio::test]
async fn disable_rejects_a_code_spent_on_the_login_leg() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, password, secret, _backup_codes, session) = enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;
    let code = next_totp_code(&secret);

    // A sniffed code buys one login; it must not also remove the second factor.
    let token = challenge(&app, &email, &password).await;
    let login = app
        .post_json(
            "/auth/totp/verify",
            json!({ "challenge_token": token, "code": code }),
        )
        .await;
    assert_eq!(login.status(), StatusCode::OK, "body: {}", login.body_str);

    let disable = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "totp_code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;

    assert_eq!(
        disable.status(),
        StatusCode::BAD_REQUEST,
        "body: {}",
        disable.body_str
    );
    assert_eq!(disable.error_code(), Some(ErrorCode::TotpCodeReplayed));
    assert!(
        totp_enabled(app.pool(), user_id).await,
        "a code already spent at login must not disable the factor"
    );
}

#[tokio::test]
async fn failed_disable_keeps_the_totp_proof_retryable() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app_with(|cfg| {
        cfg.totp.rate_limit_ip_max_attempts = 10;
        cfg.totp.rate_limit_user_max_attempts = 10;
    })
    .await
    else {
        return;
    };

    let (email, _password, secret, _backup_codes, session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;
    let code = next_totp_code(&secret);

    let injection = reject_factor_deletes_for(app.pool(), user_id).await;
    let failed = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "totp_code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;
    injection.disarm().await;

    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "body: {}",
        failed.body_str
    );
    assert!(
        totp_enabled(app.pool(), user_id).await,
        "a rolled-back disable must leave the factor enabled"
    );
    assert_eq!(
        used_code_rows_for(app.pool(), user_id, &code).await,
        0,
        "the proof's replay row must roll back with the failed disable"
    );
    assert_eq!(
        used_code_rows(app.pool(), user_id).await,
        1,
        "only the enrolment tombstone remains"
    );

    let retry = app
        .dispatch(session_request(
            &app,
            Method::DELETE,
            "/auth/totp",
            json!({ "totp_code": code }),
            &session,
            &dynamic_ip(),
        ))
        .await;
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "a rolled-back disable must not report the still-valid code as replayed: {}",
        retry.body_str
    );
    assert!(!totp_enabled(app.pool(), user_id).await);
}

// ─── Failure injection ───────────────────────────────────────────────────────

/// The cleanup drops must give up on a held table instead of blocking the run forever, and
/// the still-armed guard must remove the trigger once the table is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_gives_up_at_the_lock_timeout_and_the_guard_retries() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let injection = reject_factor_deletes_for(app.pool(), Uuid::new_v4()).await;
    let mut blocker = app.pool().begin().await.expect("blocking transaction");
    sqlx::query("LOCK TABLE totp_secrets IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .expect("hold the table");

    let mut connection = app.pool().acquire().await.expect("cleanup connection");
    let started = std::time::Instant::now();
    let blocked = drop_injection(&mut connection, injection.drop_statements()).await;
    let elapsed = started.elapsed();
    drop(connection);

    assert!(
        blocked.is_err(),
        "an ACCESS EXCLUSIVE hold must fail the drop, not wait it out"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(4)
            && elapsed <= std::time::Duration::from_secs(15),
        "the drop must give up on its own timeout, took {elapsed:?}"
    );

    blocker.rollback().await.expect("release the table");
    // Still armed: this must retry on its scratch connection and remove the trigger.
    drop(injection);

    let triggers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_trigger WHERE tgname = $1")
        .bind(SECRET_DELETE.name)
        .fetch_one(app.pool())
        .await
        .expect("count triggers");
    assert_eq!(triggers, 0, "the retry must remove the trigger");
}

/// A panicking assertion must not leave the injected trigger behind for the next test.
#[tokio::test]
async fn injected_trigger_is_removed_when_an_assertion_panics() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let (email, _password, _secret, _backup_codes, _session) =
        enabled_user(&app, &dynamic_ip()).await;
    let user_id = user_id_for_email(app.pool(), &email).await;

    let armed = std::sync::Mutex::new(Some(
        reject_challenge_inserts_for(app.pool(), user_id).await,
    ));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _injection = armed.lock().expect("injection slot").take().expect("armed");
        panic!("simulated assertion failure");
    }));
    assert!(unwound.is_err(), "the simulated assertion must unwind");

    let triggers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_trigger WHERE tgname = $1")
        .bind(CHALLENGE_INSERT.name)
        .fetch_one(app.pool())
        .await
        .expect("count triggers");
    assert_eq!(
        triggers, 0,
        "an unwinding assertion must still remove the injected trigger"
    );

    // A later test installs the same name: it must not collide with a leftover.
    reject_challenge_inserts_for(app.pool(), user_id)
        .await
        .disarm()
        .await;
}

/// A cleanup that stalls before it can connect must not hold the dropping thread past its bound.
#[tokio::test]
async fn cleanup_stalled_before_connecting_returns_at_the_deadline() {
    // A lazy pool never connects; `Drop` reads only its options, and the stall parks the
    // cleanup before it would use them, so this test needs no database.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://cleanup@127.0.0.1:1/stalled")
        .expect("build lazy pool");
    let stall = std::sync::Arc::new(CleanupStall::new(CLEANUP_STALL));
    let injection = FailureInjection {
        pool,
        name: "totp_test_stalled_cleanup",
        table: "sessions",
        armed: true,
        stall: Some(std::sync::Arc::clone(&stall)),
    };

    let started = std::time::Instant::now();
    drop(injection);
    let elapsed = started.elapsed();
    // Releases the detached thread, so it cannot outlive the test.
    stall.abandon();

    assert!(
        elapsed >= CLEANUP_DEADLINE,
        "the cleanup must get its whole bound before it is abandoned, took {elapsed:?}"
    );
    assert!(
        elapsed <= CLEANUP_DEADLINE + CLEANUP_SLACK,
        "the bound must release the dropping thread, took {elapsed:?}"
    );
}

/// Where an injected failure fires, and the name its trigger and function share.
struct InjectionTarget {
    name: &'static str,
    table: &'static str,
    event: &'static str,
    /// Row variable the per-user predicate reads; `DELETE` has only `OLD`.
    row: &'static str,
}

/// Make `sessions` inserts fail for one user, so a redemption fails after its factor is
/// verified without any test-only branch in production code.
const SESSION_INSERT: InjectionTarget = InjectionTarget {
    name: "totp_test_reject_session",
    table: "sessions",
    event: "INSERT",
    row: "NEW",
};

/// Make `two_factor_tokens` inserts fail for one user, so a login cannot mint its challenge.
const CHALLENGE_INSERT: InjectionTarget = InjectionTarget {
    name: "totp_test_reject_challenge",
    table: "two_factor_tokens",
    event: "INSERT",
    row: "NEW",
};

/// Make `totp_secrets` deletes fail for one user, so a disable fails after its proof.
const SECRET_DELETE: InjectionTarget = InjectionTarget {
    name: "totp_test_reject_secret_delete",
    table: "totp_secrets",
    event: "DELETE",
    row: "OLD",
};

/// An injected failure, removed when it goes out of scope.
///
/// `Drop` cannot await, and blocking a current-thread test runtime would stall the driver
/// the pool's sockets are registered on, so an armed guard opens its own connection on a
/// scratch thread and finishes the drops there. A panicking assertion therefore cannot
/// leave the trigger behind to collide with the next test in this binary.
struct FailureInjection {
    pool: PgPool,
    name: &'static str,
    table: &'static str,
    armed: bool,
    /// Test seam: parks the cleanup thread before it connects. See `CleanupStall`.
    stall: Option<std::sync::Arc<CleanupStall>>,
}

impl FailureInjection {
    async fn install(
        pool: &PgPool,
        target: &InjectionTarget,
        raise_message: &str,
        user_id: Uuid,
    ) -> Self {
        let InjectionTarget {
            name,
            table,
            event,
            row,
        } = *target;
        let create_function = format!(
            "CREATE OR REPLACE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION '{raise_message}'; END $$"
        );
        // The only interpolated value is a `Uuid`; a trigger predicate cannot take binds.
        let create_trigger = format!(
            "CREATE TRIGGER {name} BEFORE {event} ON {table} FOR EACH ROW \
             WHEN ({row}.user_id = '{user_id}') EXECUTE FUNCTION {name}()"
        );
        // A process killed before its guard dropped leaves the trigger behind; clear the
        // name first so a later run can install the same injection.
        let drop_trigger = format!("DROP TRIGGER IF EXISTS {name} ON {table}");
        for statement in [drop_trigger, create_function, create_trigger] {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(pool)
                .await
                .expect("install failure injection");
        }
        Self {
            // Arc-backed handle; the guard outlives the call and needs its own.
            pool: pool.clone(),
            name,
            table,
            armed: true,
            stall: None,
        }
    }

    /// Remove the injection now, on a path that is about to assert.
    ///
    /// The guard stays armed until both drops commit, so a failing or cancelled drop leaves
    /// `Drop` to retry on its scratch connection instead of leaking the trigger.
    async fn disarm(mut self) {
        let mut connection = self.pool.acquire().await.expect("cleanup connection");
        drop_injection(&mut connection, self.drop_statements())
            .await
            .expect("drop failure injection");
        self.armed = false;
    }

    fn drop_statements(&self) -> [String; 2] {
        [
            format!("DROP TRIGGER IF EXISTS {} ON {}", self.name, self.table),
            format!("DROP FUNCTION IF EXISTS {}()", self.name),
        ]
    }
}

/// Test seam that parks the cleanup thread before it connects.
///
/// The real failure mode — a connect that neither completes nor is refused — cannot be
/// produced deterministically against a live server, so a test hands the guard a gate instead.
struct CleanupStall {
    park_for: std::time::Duration,
    released: std::sync::Mutex<Option<bool>>,
    wake: std::sync::Condvar,
}

impl CleanupStall {
    fn new(park_for: std::time::Duration) -> Self {
        Self {
            park_for,
            released: std::sync::Mutex::new(None),
            wake: std::sync::Condvar::new(),
        }
    }

    /// Park until the test releases the gate or `park_for` lapses; report whether the cleanup
    /// should run. A lapsed park gives up, so an unbounded wait fails instead of hanging.
    fn park(&self) -> bool {
        let (released, _) = self
            .wake
            .wait_timeout_while(
                self.released.lock().expect("stall gate"),
                self.park_for,
                |outcome| outcome.is_none(),
            )
            .expect("stall gate");
        released.unwrap_or(false)
    }

    /// Release a parked cleanup without letting it touch the database.
    fn abandon(&self) {
        *self.released.lock().expect("stall gate") = Some(false);
        self.wake.notify_all();
    }
}

/// Bound on the cleanup drops: `DROP TRIGGER` takes `ACCESS EXCLUSIVE`, so a conflicting
/// backend would otherwise hang the test binary instead of failing.
const CLEANUP_TIMEOUT: &str = "5s";

/// Bound on the whole cleanup — connect plus both drops — measured from thread spawn.
///
/// Nothing bounds the connect: `PgConnectOptions` in sqlx 0.9 has no connect timeout, and the
/// pool's `acquire_timeout` does not apply to the raw connection `Drop` opens. Two statements
/// may legitimately spend `CLEANUP_TIMEOUT` each, so the floor is just over 10s. The value is
/// deliberately far above it: expiry detaches the cleanup thread, which can still drop a
/// trigger a later test has already re-installed, so detaching must stay a last resort.
const CLEANUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// How late the dropping frame may return after `CLEANUP_DEADLINE` before it counts as stuck.
const CLEANUP_SLACK: std::time::Duration = std::time::Duration::from_secs(5);

/// How long the proof test parks the cleanup: past the bound plus its slack, so an unbounded
/// wait trips the elapsed assertion instead of hanging the binary.
const CLEANUP_STALL: std::time::Duration = std::time::Duration::from_secs(30);

/// Drop the trigger and its function in one bounded transaction.
///
/// `IF EXISTS` makes a retry after a timeout safe.
async fn drop_injection(
    connection: &mut PgConnection,
    statements: [String; 2],
) -> Result<(), sqlx::Error> {
    let mut transaction = connection.begin().await?;
    for timeout in [
        format!("SET LOCAL lock_timeout = '{CLEANUP_TIMEOUT}'"),
        format!("SET LOCAL statement_timeout = '{CLEANUP_TIMEOUT}'"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(timeout))
            .execute(&mut *transaction)
            .await?;
    }
    for statement in statements {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await
}

impl Drop for FailureInjection {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let options = self.pool.connect_options();
        let statements = self.drop_statements();
        let stall = self.stall.take();
        let (finished, cleanup_done) = std::sync::mpsc::channel::<()>();
        // Wait for the cleanup: the next test takes `DB_LOCK` only after this frame has
        // finished unwinding.
        let cleanup = std::thread::spawn(move || {
            // Disconnected when this closure returns or panics, so it signals "finished".
            let _finished = finished;
            if let Some(stall) = stall
                && !stall.park()
            {
                return;
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("failure injection cleanup skipped: {error}");
                    return;
                }
            };
            let dropped = runtime.block_on(async move {
                let mut connection = PgConnection::connect_with(&options).await?;
                drop_injection(&mut connection, statements).await
            });
            if let Err(error) = dropped {
                eprintln!(
                    "failure injection cleanup failed ({} lock timeout): {error}",
                    CLEANUP_TIMEOUT
                );
            }
        });
        let expired = matches!(
            cleanup_done.recv_timeout(CLEANUP_DEADLINE),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        if expired {
            // The thread is detached from here on: it may still reach the database, which is
            // why `CLEANUP_DEADLINE` is sized to make this path unreachable in practice.
            eprintln!(
                "failure injection cleanup abandoned after {CLEANUP_DEADLINE:?}: still running"
            );
            return;
        }
        if cleanup.join().is_err() {
            eprintln!("failure injection cleanup thread panicked");
        }
    }
}

async fn reject_session_inserts_for(pool: &PgPool, user_id: Uuid) -> FailureInjection {
    FailureInjection::install(
        pool,
        &SESSION_INSERT,
        "injected session insert failure",
        user_id,
    )
    .await
}

async fn reject_challenge_inserts_for(pool: &PgPool, user_id: Uuid) -> FailureInjection {
    FailureInjection::install(
        pool,
        &CHALLENGE_INSERT,
        "injected challenge insert failure",
        user_id,
    )
    .await
}

async fn reject_factor_deletes_for(pool: &PgPool, user_id: Uuid) -> FailureInjection {
    FailureInjection::install(
        pool,
        &SECRET_DELETE,
        "injected factor delete failure",
        user_id,
    )
    .await
}

async fn used_code_rows(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM totp_used_codes WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count used codes")
}

async fn used_code_rows_for(pool: &PgPool, user_id: Uuid, code: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM totp_used_codes WHERE user_id = $1 AND code_hash = $2")
        .bind(user_id)
        .bind(metal_auth::totp::crypto::compute_code_replay_hash(code))
        .fetch_one(pool)
        .await
        .expect("count used code rows for hash")
}

async fn stored_backup_code_count(pool: &PgPool, user_id: Uuid) -> i32 {
    sqlx::query_scalar(
        "SELECT jsonb_array_length(backup_codes) FROM totp_secrets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count backup codes")
}

async fn totp_enabled(pool: &PgPool, user_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT enabled FROM totp_secrets WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .expect("read factor state")
        .unwrap_or_default()
}

/// Bounded poll for the disable's lock state: it must hold the user's advisory lock and be
/// waiting on a lock the gate's backend holds. A poll that expires reports a missing
/// checkpoint, not a lock-order verdict.
async fn disable_parked_on_the_gate_lock(pool: &PgPool, user_id: Uuid, gate_pid: i32) -> bool {
    const CHECKPOINT_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);
    let deadline = tokio::time::Instant::now() + CHECKPOINT_BUDGET;
    loop {
        let parked = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS ( \
                 SELECT 1 FROM pg_stat_activity activity \
                 WHERE activity.datname = current_database() \
                   AND $2 = ANY (pg_blocking_pids(activity.pid)) \
                   AND EXISTS ( \
                       SELECT 1 FROM pg_locks held \
                       WHERE held.pid = activity.pid AND held.locktype = 'advisory' \
                         AND held.granted \
                         AND held.database = (SELECT oid FROM pg_database \
                                              WHERE datname = current_database()) \
                         AND ((held.classid::bigint << 32) | held.objid::bigint) \
                             = hashtextextended(($1::uuid)::text, 0)))",
        )
        .bind(user_id)
        .bind(gate_pid)
        .fetch_one(pool)
        .await
        .expect("inspect pg_stat_activity");
        if parked {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

// ─── Harness invariants ──────────────────────────────────────────────────────

#[test]
fn test_auth_config_uses_the_validator_floor() {
    let config = test_auth_config();
    assert_eq!(config.argon2_m_cost, 19456);
    assert_eq!(config.argon2_t_cost, 2);
    assert_eq!(config.argon2_p_cost, 1);
    assert!(config.validate().is_ok());

    let production = AppConfig::default();
    assert_eq!(production.argon2_m_cost, 65536);
    assert_eq!(production.argon2_t_cost, 3);
    assert_eq!(production.argon2_p_cost, 4);
}
