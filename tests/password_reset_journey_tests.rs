mod common;

use axum::http::StatusCode;
use common::*;
use metal_auth::ErrorCode;
use serde_json::json;

const ENDPOINT_SIGNUP: &str = "/auth/signup";
const ENDPOINT_VERIFY: &str = "/auth/verify";
const ENDPOINT_LOGIN: &str = "/auth/login";
const ENDPOINT_FORGOT_PASSWORD: &str = "/auth/password/reset-request";
const ENDPOINT_RESET_PASSWORD: &str = "/auth/password/reset";

#[tokio::test]
async fn test_journey_password_reset_full_lifecycle() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let email = dynamic_email();
    let old_password = dynamic_password();
    let new_password = format!("New_{}", dynamic_password());

    // 1. Register and verify user
    let signup_res = app
        .post_json_with_ip(
            ENDPOINT_SIGNUP,
            json!({
                "email": email,
                "password": old_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(signup_res.status(), StatusCode::OK);

    let verify_token = app
        .email_sender
        .verification_token_for(&email)
        .expect("verification token dispatched");
    let verify_res = app
        .post_json_with_ip(
            ENDPOINT_VERIFY,
            json!({ "token": verify_token }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(verify_res.status(), StatusCode::OK);

    // Verify initial login succeeds with old password
    let initial_login_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": old_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(initial_login_res.status(), StatusCode::OK);
    let user_id = initial_login_res.json()["user_id"]
        .as_str()
        .expect("user_id present")
        .to_string();

    // 2. Request password reset via POST /auth/password/reset-request
    let reset_req_res = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_req_res.status(), StatusCode::OK);
    assert_eq!(
        reset_req_res.json()["message"],
        "if an account with that email exists, a password reset link has been sent"
    );

    // 3. Capture reset email from app.email_sender and extract reset token
    let reset_calls = app.email_sender.reset_calls();
    assert_eq!(reset_calls.len(), 1, "exactly one reset email captured");
    let reset_payload = &reset_calls[0];
    assert_eq!(reset_payload.to, email);
    assert_eq!(reset_payload.user_id.to_string(), user_id);
    let user_uuid = reset_payload.user_id;

    // Assert exactly 1 password reset token exists in database for this user
    assert_eq!(
        count_reset_tokens_for_user(app.pool(), user_uuid)
            .await
            .expect("fetch reset token count post-request"),
        1,
        "database must contain exactly 1 reset token row after reset request"
    );

    let user_before_reset = get_user_by_id(app.pool(), user_uuid)
        .await
        .expect("fetch user before password reset");

    let reset_token_from_url = reset_payload
        .url
        .split("token=")
        .nth(1)
        .expect("token query param present in email reset url");
    assert_eq!(reset_token_from_url, reset_payload.token);
    assert_eq!(reset_token_from_url.len(), 64);

    // Sleep buffer ensures clock advancement beyond PostgreSQL microsecond/tick boundary
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // 4. Submit new password via POST /auth/password/reset
    let reset_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": reset_token_from_url,
                "new_password": new_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_res.status(), StatusCode::OK);
    assert_eq!(reset_res.json()["message"], "password reset successful");

    // Assert reset token row was consumed/purged from database
    assert_eq!(
        count_reset_tokens_for_user(app.pool(), user_uuid)
            .await
            .expect("fetch reset token count post-reset"),
        0,
        "consumed password reset token must be deleted from database"
    );

    // Assert password_hash was mutated and updated_at was updated
    let user_after_reset = get_user_by_id(app.pool(), user_uuid)
        .await
        .expect("fetch user after password reset");
    assert_ne!(
        user_after_reset.password_hash, user_before_reset.password_hash,
        "password hash must mutate in database upon reset"
    );
    assert!(
        user_after_reset.updated_at > user_before_reset.created_at,
        "updated_at must be strictly greater than created_at upon password reset"
    );
    assert!(
        user_after_reset.updated_at > user_before_reset.updated_at,
        "updated_at must advance upon password reset"
    );

    // 5. Attempt login with old password -> 401 Unauthorized (INVALID_CREDENTIALS)
    let old_login_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": old_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(old_login_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        old_login_res.error_code(),
        Some(ErrorCode::InvalidCredentials)
    );

    // 6. Attempt login with new password -> 200 OK with user_id
    let new_login_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": new_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(new_login_res.status(), StatusCode::OK);
    assert_eq!(new_login_res.json()["user_id"], user_id);
}

#[tokio::test]
async fn test_journey_password_reset_unblocks_an_unverified_account() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let email = dynamic_email();
    let old_password = dynamic_password();
    let new_password = format!("New_{}", dynamic_password());

    // 1. Register but never verify: login is refused.
    let signup_res = app
        .post_json_with_ip(
            ENDPOINT_SIGNUP,
            json!({ "email": email, "password": old_password }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(signup_res.status(), StatusCode::OK);
    let user_id = app.email_sender.verification_calls()[0].user_id;

    let refused = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({ "email": email, "password": old_password }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    // 2. Reset the password: the reset link proves mailbox possession.
    let reset_req = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_req.status(), StatusCode::OK);
    let reset_token = app
        .email_sender
        .reset_token_for(&email)
        .expect("reset link dispatched");

    let reset_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({ "token": reset_token, "new_password": new_password }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_res.status(), StatusCode::OK);

    // 3. The account is verified in the DB and login now succeeds.
    assert!(
        is_email_verified(app.pool(), user_id)
            .await
            .expect("fetch verification status"),
        "reset must mark the email verified"
    );
    let login_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({ "email": email, "password": new_password }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_journey_password_reset_invalid_or_expired_token() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let email = dynamic_email();
    let initial_password = dynamic_password();
    let replacement_password_1 = format!("Rep1_{}", dynamic_password());
    let replacement_password_2 = format!("Rep2_{}", dynamic_password());

    // 1. Register and verify user
    let signup_res = app
        .post_json_with_ip(
            ENDPOINT_SIGNUP,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(signup_res.status(), StatusCode::OK);

    let verify_token = app
        .email_sender
        .verification_token_for(&email)
        .expect("verification token dispatched");
    let verify_res = app
        .post_json_with_ip(
            ENDPOINT_VERIFY,
            json!({ "token": verify_token }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(verify_res.status(), StatusCode::OK);

    let login_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_res.status(), StatusCode::OK);
    let user_id = login_res.json()["user_id"]
        .as_str()
        .expect("user_id present")
        .to_string();
    let user_uuid = uuid::Uuid::parse_str(&user_id).expect("valid uuid");

    // 2. Attempt reset with invalid/tampered token -> 400 Bad Request (INVALID_TOKEN)
    let invalid_token = "deadbeef".repeat(8);
    let invalid_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": invalid_token,
                "new_password": replacement_password_1
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(invalid_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(invalid_res.error_code(), Some(ErrorCode::InvalidToken));

    // Malformed length token -> 400 Bad Request (INVALID_TOKEN)
    let malformed_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": "malformed_short_token",
                "new_password": replacement_password_1
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(malformed_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(malformed_res.error_code(), Some(ErrorCode::InvalidToken));

    // 3. Request reset, expire token in DB using expire_reset_tokens_for_user, attempt reset -> 400 Bad Request (TOKEN_EXPIRED)
    let reset_req_1 = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_req_1.status(), StatusCode::OK);

    let token_1 = app
        .email_sender
        .reset_token_for(&email)
        .expect("reset token dispatched");

    expire_reset_tokens_for_user(app.pool(), user_uuid)
        .await
        .expect("expire reset tokens in DB");

    let expired_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_1,
                "new_password": replacement_password_1
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(expired_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(expired_res.error_code(), Some(ErrorCode::TokenExpired));

    // Invariant: password remains unchanged after expired token rejection; initial password still works
    let post_expired_login = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(
        post_expired_login.status(),
        StatusCode::OK,
        "old password must still succeed after an expired reset token is rejected"
    );

    // 4. Successfully reset password with valid token, then attempt to replay/reuse the same token -> 400 Bad Request
    let reset_req_2 = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_req_2.status(), StatusCode::OK);

    let token_2 = app
        .email_sender
        .reset_token_for(&email)
        .expect("reset token 2 dispatched");

    // First consumption succeeds
    let valid_reset_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_2,
                "new_password": replacement_password_1
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(valid_reset_res.status(), StatusCode::OK);
    assert_eq!(
        valid_reset_res.json()["message"],
        "password reset successful"
    );

    // Replay attempt with the exact same consumed token -> 400 Bad Request (INVALID_TOKEN)
    let replay_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_2,
                "new_password": replacement_password_2
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(replay_res.error_code(), Some(ErrorCode::InvalidToken));

    // Outstanding reset tokens count must be 0
    let token_count = count_reset_tokens_for_user(app.pool(), user_uuid)
        .await
        .expect("count reset tokens");
    assert_eq!(token_count, 0, "all tokens revoked after reset");

    // Login succeeds with replacement_password_1, not initial or replacement_password_2
    let login_replacement_1 = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": replacement_password_1
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_replacement_1.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_journey_password_reset_nonexistent_email_enumeration() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let nonexistent_email = dynamic_email();

    // 1. Assert user does not exist in DB prior to request
    let user_count = count_users_by_email(app.pool(), &nonexistent_email)
        .await
        .expect("count users by email");
    assert_eq!(user_count, 0, "email must not exist in DB");

    // Clear any prior captured emails to ensure clean slate
    app.email_sender.clear();

    // 2. Request forgot-password for nonexistent email
    let reset_req_res = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": nonexistent_email }),
            &dynamic_ip(),
        )
        .await;

    // 3. Assert response returns 200 with identical anti-enumeration message
    assert_eq!(reset_req_res.status(), StatusCode::OK);
    assert_eq!(
        reset_req_res.json()["message"],
        "if an account with that email exists, a password reset link has been sent"
    );

    // 4. Assert zero emails were dispatched via app.email_sender
    assert_eq!(
        app.email_sender.reset_calls().len(),
        0,
        "zero reset emails dispatched for nonexistent email"
    );
    assert_eq!(
        app.email_sender.verification_calls().len(),
        0,
        "zero verification emails dispatched for nonexistent email"
    );
}

#[tokio::test]
async fn test_journey_password_reset_multi_token_invalidation() {
    let _guard = DB_LOCK.lock().await;
    let Some(app) = setup_test_app().await else {
        return;
    };

    let email = dynamic_email();
    let initial_password = dynamic_password();
    let new_password_b = format!("NewB_{}", dynamic_password());
    let attempted_password_a = format!("NewA_{}", dynamic_password());

    // 1. Register and verify user
    let signup_res = app
        .post_json_with_ip(
            ENDPOINT_SIGNUP,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(signup_res.status(), StatusCode::OK);

    let verify_token = app
        .email_sender
        .verification_token_for(&email)
        .expect("verification token dispatched");
    let verify_res = app
        .post_json_with_ip(
            ENDPOINT_VERIFY,
            json!({ "token": verify_token }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(verify_res.status(), StatusCode::OK);

    let initial_login = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(initial_login.status(), StatusCode::OK);
    let user_id = initial_login.json()["user_id"]
        .as_str()
        .expect("user_id present")
        .to_string();
    let user_uuid = uuid::Uuid::parse_str(&user_id).expect("valid uuid");

    // 2. First password reset request -> captures token_A
    let req_a_res = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(req_a_res.status(), StatusCode::OK);

    let reset_calls_after_a = app.email_sender.reset_calls();
    assert_eq!(reset_calls_after_a.len(), 1);
    let token_a = reset_calls_after_a[0].token.clone();

    // 3. Second password reset request -> captures token_B
    let req_b_res = app
        .post_json_with_ip(
            ENDPOINT_FORGOT_PASSWORD,
            json!({ "email": email }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(req_b_res.status(), StatusCode::OK);

    let reset_calls_after_b = app.email_sender.reset_calls();
    assert_eq!(reset_calls_after_b.len(), 2);
    let token_b = reset_calls_after_b[1].token.clone();

    assert_ne!(
        token_a, token_b,
        "two consecutive reset requests must generate distinct tokens"
    );

    // Single-live-token policy: the second request revokes the first, so only
    // the newest token survives.
    let token_count_pre = count_reset_tokens_for_user(app.pool(), user_uuid)
        .await
        .expect("count reset tokens");
    assert_eq!(
        token_count_pre, 1,
        "only the newest reset token must survive"
    );

    // Superseded token_A is already dead before any consume.
    let reset_a_early_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_a,
                "new_password": attempted_password_a
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_a_early_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reset_a_early_res.error_code(),
        Some(ErrorCode::InvalidToken)
    );

    // 4. Consume token_B to reset password to new_password_b
    let reset_b_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_b,
                "new_password": new_password_b
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_b_res.status(), StatusCode::OK);
    assert_eq!(reset_b_res.json()["message"], "password reset successful");

    // 5. Invariant: Resetting password invalidates all outstanding tokens for this user
    // Attempting to consume token_A must be rejected with 400 Bad Request (INVALID_TOKEN)
    let reset_a_res = app
        .post_json_with_ip(
            ENDPOINT_RESET_PASSWORD,
            json!({
                "token": token_a,
                "new_password": attempted_password_a
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(reset_a_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(reset_a_res.error_code(), Some(ErrorCode::InvalidToken));

    // DB token count must now be 0
    let token_count_post = count_reset_tokens_for_user(app.pool(), user_uuid)
        .await
        .expect("count reset tokens");
    assert_eq!(
        token_count_post, 0,
        "all outstanding reset tokens must be deleted"
    );

    // 6. Verify login behavior: new_password_b succeeds, initial_password and attempted_password_a fail
    let login_b_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": new_password_b
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_b_res.status(), StatusCode::OK);

    let login_old_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": initial_password
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_old_res.status(), StatusCode::UNAUTHORIZED);

    let login_attempted_a_res = app
        .post_json_with_ip(
            ENDPOINT_LOGIN,
            json!({
                "email": email,
                "password": attempted_password_a
            }),
            &dynamic_ip(),
        )
        .await;
    assert_eq!(login_attempted_a_res.status(), StatusCode::UNAUTHORIZED);
}
