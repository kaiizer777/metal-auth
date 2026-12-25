#![cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
// Postgres tests require axum; without it the shared contract helpers have no compiled caller.
#![cfg_attr(
    all(
        feature = "postgres",
        not(feature = "axum"),
        not(feature = "mysql"),
        not(feature = "mongodb")
    ),
    allow(dead_code)
)]

mod common;

use std::time::Duration;

use chrono::Utc;
#[cfg(all(feature = "postgres", feature = "axum"))]
use common::setup_test_app;
use metal_auth::{
    DatabaseBackend, DatabaseStore, DualRateHitOutcome, OAuthConfig, OAuthStateManager,
    RateHitOutcome, RateHitRejection, RateHitSpec, RateLimitConfig, RateLimiter, SharedStateStore,
};
use sha2::Digest;
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
// Generic Store Contract Assertion Helpers
// ─────────────────────────────────────────────────────────────────────────────

// Serializes the two helpers that prune the whole shared-state table.
static SHARED_STATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn assert_users_lifecycle(store: &dyn DatabaseStore, expect_transaction_not_supported: bool) {
    let email = format!("store_user_{}@example.com", Uuid::new_v4());
    let password_hash = "$argon2id$v=19$m=19456,t=2,p=1$fake_hash_value";

    // 1. Create
    let user = store
        .users()
        .create_user(&email, password_hash)
        .await
        .expect("create user via store");
    assert_eq!(user.email, email);
    assert!(!user.email_verified);

    // 2. Fetch by ID and Email
    let by_id = store
        .users()
        .get_user_by_id(user.id)
        .await
        .expect("fetch by id")
        .expect("user exists");
    assert_eq!(by_id.id, user.id);

    let by_email = store
        .users()
        .get_user_by_email(&email)
        .await
        .expect("fetch by email")
        .expect("user exists");
    assert_eq!(by_email.id, user.id);

    // 3. Set email verified
    store
        .users()
        .set_email_verified(user.id, true)
        .await
        .expect("set verified");
    let verified = store
        .users()
        .get_user_by_id(user.id)
        .await
        .expect("fetch verified")
        .expect("user exists");
    assert!(verified.email_verified);

    // 4. Update password hash
    let new_hash = "$argon2id$v=19$m=19456,t=2,p=1$updated_hash";
    store
        .users()
        .update_password_hash(user.id, new_hash)
        .await
        .expect("update password");
    let updated = store
        .users()
        .get_user_by_id(user.id)
        .await
        .expect("fetch updated")
        .expect("user exists");
    assert_eq!(updated.password_hash, new_hash);

    // 5. Delete user. Standalone Mongo without the explicit opt-in rejects
    // the cascade; the guard must leave the user intact. A child row is seeded
    // first so a regression that deletes children before hitting the guard is
    // visible in both arms.
    let session_token_hash = hex::encode(sha2::Sha256::digest(Uuid::new_v4().as_bytes()));
    store
        .sessions()
        .create_session(
            user.id,
            &session_token_hash,
            "cookie",
            None,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("create session for cascade guard");
    match store.users().delete_user(user.id).await {
        Ok(deleted) => {
            assert!(
                !expect_transaction_not_supported,
                "backend ran the cascade but the caller expected a TransactionNotSupported rejection"
            );
            assert!(deleted);
            let after_delete = store
                .users()
                .get_user_by_id(user.id)
                .await
                .expect("fetch deleted user");
            assert!(after_delete.is_none());
            assert!(
                store
                    .sessions()
                    .get_session_by_token_hash(&session_token_hash)
                    .await
                    .expect("fetch session after cascade")
                    .is_none(),
                "the cascade must remove the seeded child row"
            );

            let deleted_again = store
                .users()
                .delete_user(user.id)
                .await
                .expect("delete non-existent user");
            assert!(!deleted_again);
        }
        Err(metal_auth::AppError::TransactionNotSupported) => {
            assert!(
                expect_transaction_not_supported,
                "backend rejected the cascade with TransactionNotSupported but the caller expected it to run"
            );
            assert!(
                store
                    .users()
                    .get_user_by_id(user.id)
                    .await
                    .expect("fetch user after rejected delete")
                    .is_some(),
                "the guard must leave the user intact"
            );
            assert!(
                store
                    .sessions()
                    .get_session_by_token_hash(&session_token_hash)
                    .await
                    .expect("fetch session after rejected delete")
                    .is_some(),
                "the guard must leave child rows intact"
            );
        }
        Err(e) => panic!("unexpected delete error: {e:?}"),
    }
}

async fn assert_sessions_lifecycle(store: &dyn DatabaseStore) {
    let email = format!("store_session_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");

    let token_hash = hex::encode(sha2::Sha256::digest(b"test_session_token"));
    let expires = Utc::now() + chrono::Duration::hours(1);

    // 1. Create session
    let session = store
        .sessions()
        .create_session(
            user.id,
            &token_hash,
            "cookie",
            Some("csrf_token_abc"),
            expires,
        )
        .await
        .expect("create session");
    assert_eq!(session.user_id, user.id);
    assert_eq!(session.token_hash, token_hash);

    // 2. Fetch by token hash
    let fetched = store
        .sessions()
        .get_session_by_token_hash(&token_hash)
        .await
        .expect("fetch session")
        .expect("session exists");
    assert_eq!(fetched.id, session.id);

    // 3. List user sessions
    let list = store
        .sessions()
        .list_user_sessions(user.id)
        .await
        .expect("list sessions");
    assert_eq!(list.len(), 1);

    // 4. Rotate session
    let new_token_hash = hex::encode(sha2::Sha256::digest(b"rotated_session_token"));
    store
        .sessions()
        .rotate_session(session.id, &new_token_hash, Some("new_csrf"), Utc::now())
        .await
        .expect("rotate session");

    assert!(
        store
            .sessions()
            .get_session_by_token_hash(&token_hash)
            .await
            .expect("fetch old")
            .is_none()
    );
    assert!(
        store
            .sessions()
            .get_session_by_token_hash(&new_token_hash)
            .await
            .expect("fetch new")
            .is_some()
    );

    // 5. Delete session
    store
        .sessions()
        .delete_session(session.id)
        .await
        .expect("delete session");
    assert!(
        store
            .sessions()
            .get_session_by_token_hash(&new_token_hash)
            .await
            .expect("fetch deleted")
            .is_none()
    );

    // 6. Delete by token hash
    let token_hash_2 = hex::encode(sha2::Sha256::digest(b"test_session_token_2"));
    let session_2 = store
        .sessions()
        .create_session(user.id, &token_hash_2, "cookie", None, expires)
        .await
        .expect("create second session");
    assert_eq!(session_2.user_id, user.id);

    let deleted_by_hash = store
        .sessions()
        .delete_by_token_hash(&token_hash_2)
        .await
        .expect("delete by token hash");
    assert!(deleted_by_hash);
    assert!(
        store
            .sessions()
            .get_session_by_token_hash(&token_hash_2)
            .await
            .expect("fetch deleted by hash")
            .is_none()
    );

    let deleted_again = store
        .sessions()
        .delete_by_token_hash(&token_hash_2)
        .await
        .expect("delete already deleted session by hash");
    assert!(!deleted_again);

    let _ = store.users().delete_user(user.id).await;
}

async fn assert_tokens_lifecycle(store: &dyn DatabaseStore) {
    let email = format!("store_tokens_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");

    let v_hash = [42u8; 32];
    let expires = Utc::now() + chrono::Duration::hours(1);

    // Verification token
    let v_token = store
        .tokens()
        .create_verification_token(user.id, &v_hash, expires)
        .await
        .expect("create vtoken");
    assert_eq!(v_token.user_id, user.id);

    let consumed = store
        .tokens()
        .consume_verification_token(&v_hash)
        .await
        .expect("consume vtoken")
        .expect("vtoken was present");
    assert_eq!(consumed.user_id, user.id);

    let double_consumed = store
        .tokens()
        .consume_verification_token(&v_hash)
        .await
        .expect("second consume call");
    assert!(double_consumed.is_none());

    // Password reset token
    let r_hash = [99u8; 32];
    let r_token = store
        .tokens()
        .create_password_reset_token(user.id, &r_hash, expires)
        .await
        .expect("create rtoken");
    assert_eq!(r_token.user_id, user.id);

    let deleted = store
        .tokens()
        .delete_user_password_reset_tokens(user.id)
        .await
        .expect("delete user rtokens");
    assert_eq!(deleted, 1);

    // Verification tokens deletion for user
    let v_hash_2 = [77u8; 32];
    store
        .tokens()
        .create_verification_token(user.id, &v_hash_2, expires)
        .await
        .expect("create second vtoken");
    let deleted_vtokens = store
        .tokens()
        .delete_verification_tokens_for_user(user.id)
        .await
        .expect("delete user verification tokens");
    assert_eq!(deleted_vtokens, 1);
    let consumed_after_delete = store
        .tokens()
        .consume_verification_token(&v_hash_2)
        .await
        .expect("consume after delete");
    assert!(consumed_after_delete.is_none());

    let _ = store.users().delete_user(user.id).await;
}

async fn assert_two_factor_token_round_trip(store: &dyn DatabaseStore) {
    let email = format!("store_2fa_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");

    // Consume of a hash that was never stored returns None, not an error.
    let missing = store
        .totp()
        .consume_two_factor_token(&[7u8; 32])
        .await
        .expect("consume missing");
    assert!(missing.is_none());

    let token_hash = sha2::Sha256::digest(Uuid::new_v4().as_bytes()).to_vec();
    let expires = Utc::now() + chrono::Duration::minutes(5);

    let created = store
        .totp()
        .create_two_factor_token(user.id, &token_hash, "test-credential-hash", expires)
        .await
        .expect("create two-factor token");
    assert_eq!(created.user_id, user.id);
    assert_eq!(created.token_hash, token_hash);

    let consumed = store
        .totp()
        .consume_two_factor_token(&token_hash)
        .await
        .expect("consume two-factor token")
        .expect("token was present");
    assert_eq!(consumed.id, created.id);

    let second = store
        .totp()
        .consume_two_factor_token(&token_hash)
        .await
        .expect("second consume call");
    assert!(second.is_none());

    let _ = store.users().delete_user(user.id).await;
}

async fn assert_outbox_lifecycle(store: &dyn DatabaseStore) {
    let recipient = format!("outbox_{}@example.com", Uuid::new_v4());
    let payload = serde_json::json!({"action": "verify", "link": "https://example.com"});

    let outbox = store
        .outbox()
        .insert_outbox(&recipient, "verification", payload)
        .await
        .expect("insert outbox");
    assert_eq!(outbox.recipient, recipient);
    assert_eq!(outbox.status, "pending");

    let claimed = store
        .outbox()
        .claim_pending_outbox(10, Duration::from_secs(30))
        .await
        .expect("claim outbox");
    assert!(claimed.iter().any(|item| item.id == outbox.id));
    let claimed_deadline = claimed
        .iter()
        .find(|item| item.id == outbox.id)
        .expect("claimed row")
        .next_retry_at;

    store
        .outbox()
        .mark_outbox_sent(outbox.id, claimed_deadline)
        .await
        .expect("mark outbox sent");
}

async fn assert_transaction_commit_and_rollback(
    store: &dyn DatabaseStore,
    expect_transaction_not_supported: bool,
) {
    let tx_res = store.begin().await;
    match tx_res {
        Ok(mut tx) => {
            assert!(
                !expect_transaction_not_supported,
                "backend ran transactions but the caller expected a TransactionNotSupported rejection"
            );
            // 1. Rollback test
            let email_aborted = format!("tx_abort_{}@example.com", Uuid::new_v4());
            tx.users()
                .create_user(&email_aborted, "hash")
                .await
                .expect("create user in tx");
            tx.rollback().await.expect("rollback tx");

            let aborted_user = store
                .users()
                .get_user_by_email(&email_aborted)
                .await
                .expect("fetch aborted user");
            assert!(aborted_user.is_none(), "rolled back user must not exist");

            // 2. Commit test
            let email_committed = format!("tx_commit_{}@example.com", Uuid::new_v4());
            let mut tx = store.begin().await.expect("begin tx");
            let created = tx
                .users()
                .create_user(&email_committed, "hash")
                .await
                .expect("create user in tx");
            tx.commit().await.expect("commit tx");

            let committed_user = store
                .users()
                .get_user_by_email(&email_committed)
                .await
                .expect("fetch committed user");
            assert!(committed_user.is_some(), "committed user must exist");
            let _ = store.users().delete_user(created.id).await;

            // 3. Tx outbox unsupported methods return proper database errors (on Postgres)
            {
                let mut tx = store.begin().await.expect("begin tx");
                let claim_err = tx
                    .outbox()
                    .claim_pending_outbox(10, Duration::from_secs(30))
                    .await;
                if store.backend() == DatabaseBackend::Postgres {
                    assert!(claim_err.is_err());
                }
                let recover_err = tx
                    .outbox()
                    .recover_stale_processing(Duration::from_secs(30))
                    .await;
                if store.backend() == DatabaseBackend::Postgres {
                    assert!(recover_err.is_err());
                }
                tx.rollback().await.expect("rollback tx");
            }

            // 4. Tx delete methods with rollback
            let email_to_delete = format!("tx_del_{}@example.com", Uuid::new_v4());
            let u = store
                .users()
                .create_user(&email_to_delete, "hash")
                .await
                .expect("create user");
            let mut tx = store.begin().await.expect("begin tx");
            let deleted_in_tx = tx
                .users()
                .delete_user(u.id)
                .await
                .expect("delete user in tx");
            assert!(deleted_in_tx);
            tx.rollback().await.expect("rollback tx");
            assert!(
                store
                    .users()
                    .get_user_by_id(u.id)
                    .await
                    .expect("get user")
                    .is_some()
            );
            let _ = store.users().delete_user(u.id).await;
        }
        Err(metal_auth::AppError::TransactionNotSupported) => {
            assert!(
                expect_transaction_not_supported,
                "backend rejected begin() with TransactionNotSupported but the caller expected transactions to run"
            );
        }
        Err(e) => panic!("unexpected error beginning tx: {:?}", e),
    }
}

async fn assert_oauth_round_trip(
    store: &dyn DatabaseStore,
    expect_transaction_not_supported: bool,
) {
    let email = format!("store_oauth_{}@example.com", Uuid::new_v4());
    let raw_oauth_email = format!("  MixedCase_{}@Example.COM  ", Uuid::new_v4());
    let expected_oauth_email = raw_oauth_email.trim().to_lowercase();
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");
    let other_user = store
        .users()
        .create_user(
            &format!("store_oauth_other_{}@example.com", Uuid::new_v4()),
            "hash",
        )
        .await
        .expect("create other user");
    let zero_link_user = store
        .users()
        .create_user(
            &format!("store_oauth_zero_{}@example.com", Uuid::new_v4()),
            "hash",
        )
        .await
        .expect("create zero-link user");

    let p_uid = format!("uid_{}", Uuid::new_v4());
    let account = store
        .oauth()
        .link_account(user.id, "google", &p_uid, &raw_oauth_email)
        .await
        .expect("link oauth account");
    assert_eq!(account.user_id, user.id);
    assert_eq!(account.email, expected_oauth_email);

    let duplicate_err = store
        .oauth()
        .link_account(user.id, "google", &p_uid, &email)
        .await
        .unwrap_err();
    assert!(matches!(
        duplicate_err,
        metal_auth::AppError::OAuthAccountLinkConflict
    ));

    let cross_user_err = store
        .oauth()
        .link_account(other_user.id, "google", &p_uid, &email)
        .await
        .unwrap_err();
    assert!(matches!(
        cross_user_err,
        metal_auth::AppError::OAuthAccountLinkConflict
    ));

    let missing = store
        .oauth()
        .get_account("google", &format!("uid_{}", Uuid::new_v4()))
        .await
        .expect("get missing account");
    assert!(missing.is_none());

    let fetched = store
        .oauth()
        .get_account("google", &p_uid)
        .await
        .expect("get account")
        .expect("account exists");
    assert_eq!(fetched.id, account.id);
    assert_eq!(fetched.email, expected_oauth_email);

    let listed = store
        .oauth()
        .list_accounts_for_user(user.id)
        .await
        .expect("list accounts");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, account.id);

    let unlinked = store
        .oauth()
        .unlink_account(user.id, "google")
        .await
        .expect("unlink account");
    assert!(unlinked);

    let after_unlink = store
        .oauth()
        .get_account("google", &p_uid)
        .await
        .expect("get after unlink");
    assert!(after_unlink.is_none());

    // Cascade delete: 0 linked accounts. Standalone Mongo without the explicit
    // opt-in rejects the cascade; the guard must leave the user intact.
    match store.users().delete_user(zero_link_user.id).await {
        Ok(deleted) => {
            assert!(
                !expect_transaction_not_supported,
                "backend ran the cascade but the caller expected a TransactionNotSupported rejection"
            );
            assert!(deleted);
        }
        Err(metal_auth::AppError::TransactionNotSupported) => {
            assert!(
                expect_transaction_not_supported,
                "backend rejected the cascade with TransactionNotSupported but the caller expected it to run"
            );
            assert!(
                store
                    .users()
                    .get_user_by_id(zero_link_user.id)
                    .await
                    .expect("fetch user after rejected cascade")
                    .is_some(),
                "the guard must leave the user intact"
            );
            let _ = store.users().delete_user(other_user.id).await;
            return;
        }
        Err(e) => panic!("unexpected delete error: {e:?}"),
    }

    // Cascade delete: N linked accounts
    let p_uid_1 = format!("uid1_{}", Uuid::new_v4());
    let p_uid_2 = format!("uid2_{}", Uuid::new_v4());
    store
        .oauth()
        .link_account(user.id, "google", &p_uid_1, &email)
        .await
        .expect("link google for cascade");
    store
        .oauth()
        .link_account(user.id, "github", &p_uid_2, &email)
        .await
        .expect("link github for cascade");

    assert!(
        store
            .users()
            .delete_user(user.id)
            .await
            .expect("delete user with N linked accounts")
    );
    assert!(
        store
            .oauth()
            .get_account("google", &p_uid_1)
            .await
            .expect("get cascaded google")
            .is_none()
    );
    assert!(
        store
            .oauth()
            .get_account("github", &p_uid_2)
            .await
            .expect("get cascaded github")
            .is_none()
    );
    assert!(
        store
            .oauth()
            .list_accounts_for_user(user.id)
            .await
            .expect("list cascaded accounts")
            .is_empty()
    );

    let _ = store.users().delete_user(other_user.id).await;
}

async fn assert_totp_upsert_enabled_row_rejected(store: &dyn DatabaseStore) {
    let email = format!("store_totp_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");

    let encrypted_secret = vec![1, 2, 3, 4, 5];
    let backup_codes = serde_json::json!(["code1", "code2"]);

    let secret = store
        .totp()
        .upsert_secret(user.id, &encrypted_secret, backup_codes.clone())
        .await
        .expect("upsert secret");
    assert!(!secret.enabled);

    store
        .totp()
        .enable_totp(user.id)
        .await
        .expect("enable totp");

    let already_enabled_err = store
        .totp()
        .upsert_secret(user.id, &encrypted_secret, backup_codes)
        .await
        .unwrap_err();
    assert!(
        matches!(
            already_enabled_err,
            metal_auth::AppError::TotpAlreadyEnabled
        ),
        "expected TotpAlreadyEnabled, got {:?}",
        already_enabled_err
    );

    let _ = store.users().delete_user(user.id).await;
}

async fn assert_shared_state_lifecycle(store: &dyn DatabaseStore) {
    let _guard = SHARED_STATE_LOCK.lock().await;
    let suffix = Uuid::new_v4();
    let key = |name: &str| format!("shared_{suffix}_{name}");
    let base = Utc::now();
    let at = |secs: i64| base + chrono::Duration::seconds(secs);
    let window = Duration::from_secs(60);
    let cooldown = Some(Duration::from_secs(300));

    // Only this binary uses the shared tables; clear stale rows from prior runs.
    let shared = store.shared_state_store();
    shared.set_test_now(Some(at(31_536_000)));
    shared.prune_expired().await.expect("initial prune");

    // Capacity: expired rows are pruned before counting a new key.
    let expired_key = key("expired");
    let cap_key = key("cap");
    let other_key = key("other");
    shared.set_test_now(Some(at(0)));
    assert_eq!(
        shared
            .record_rate_hit(&expired_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record expired-to-be key"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(11)));
    assert_eq!(
        shared
            .record_rate_hit(&cap_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record after expired prune"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(11)));
    // At capacity, a new key evicts the soonest-expiring unlocked row
    // instead of being rejected: cap_key is admitted over, then re-hit
    // as newly inserted after other_key evicted it.
    assert_eq!(
        shared
            .record_rate_hit(&other_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record over capacity"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(12)));
    assert_eq!(
        shared
            .record_rate_hit(&cap_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("re-hit evicted key"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(12)));
    // Existing keys are exempt from capacity and still evaluated.
    assert_eq!(
        shared
            .record_rate_hit(&cap_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record existing key at capacity"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(31_536_000)));

    // All-locked residue: with every row locked, a new key is genuinely
    // exhausted and the locked row survives (never evicted).
    shared
        .prune_expired()
        .await
        .expect("clear rows for all-locked leg");
    shared.set_test_now(Some(at(100)));
    assert!(matches!(
        shared
            .record_rate_hit(&cap_key, window, 0, cooldown, 1)
            .await
            .expect("seed locked row"),
        RateHitOutcome::Lockout { .. }
    ));
    shared.set_test_now(Some(at(101)));
    assert_eq!(
        shared
            .record_rate_hit(&other_key, window, 5, None, 1)
            .await
            .expect("record over all-locked capacity"),
        RateHitOutcome::CapacityExhausted
    );
    shared.set_test_now(Some(at(102)));
    assert!(matches!(
        shared
            .record_rate_hit(&cap_key, window, 5, None, 1)
            .await
            .expect("re-hit locked row"),
        RateHitOutcome::Lockout { .. }
    ));
    shared
        .reset_rate_key(&cap_key)
        .await
        .expect("clear locked row");

    // Survivor selection: the soonest-expiring unlocked row is evicted,
    // the later-expiring row survives with its counter intact.
    let early_key = key("early");
    let late_key = key("late");
    let fresh_key = key("fresh");
    shared.set_test_now(Some(at(200)));
    assert_eq!(
        shared
            .record_rate_hit(&early_key, Duration::from_secs(10), 5, None, 2)
            .await
            .expect("record early-expiring row"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(201)));
    assert_eq!(
        shared
            .record_rate_hit(&late_key, window, 5, None, 2)
            .await
            .expect("record late-expiring row"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(202)));
    assert_eq!(
        shared
            .record_rate_hit(&fresh_key, window, 5, None, 2)
            .await
            .expect("record fresh row over capacity"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(203)));
    assert_eq!(
        shared
            .record_rate_hit(&late_key, window, 5, None, 2)
            .await
            .expect("re-hit surviving row"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(204)));
    assert_eq!(
        shared
            .record_rate_hit(&early_key, window, 5, None, 2)
            .await
            .expect("re-hit evicted row"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    for k in [&early_key, &late_key, &fresh_key] {
        shared.reset_rate_key(k).await.expect("clear eviction rows");
    }

    // Admit to lockout; an active lockout records nothing.
    let shared = store.shared_state_store();
    let lock_key = key("lock");
    shared.set_test_now(Some(at(100)));
    assert_eq!(
        shared
            .record_rate_hit(&lock_key, window, 2, cooldown, 100)
            .await
            .expect("first hit"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.set_test_now(Some(at(101)));
    assert_eq!(
        shared
            .record_rate_hit(&lock_key, window, 2, cooldown, 100)
            .await
            .expect("second hit"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(102)));
    assert_eq!(
        shared
            .record_rate_hit(&lock_key, window, 2, cooldown, 100)
            .await
            .expect("lockout hit"),
        RateHitOutcome::Lockout {
            retry_after_secs: 300,
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(103)));
    assert_eq!(
        shared
            .record_rate_hit(&lock_key, window, 2, cooldown, 100)
            .await
            .expect("locked hit"),
        RateHitOutcome::Lockout {
            retry_after_secs: 299,
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(104)));
    assert_eq!(
        shared
            .remaining_cooldown(&lock_key)
            .await
            .expect("remaining cooldown"),
        Some(298)
    );
    shared.set_test_now(Some(at(104)));
    assert_eq!(
        shared
            .remaining_cooldown(&key("unknown"))
            .await
            .expect("unknown cooldown"),
        None
    );
    shared.set_test_now(Some(at(403)));
    // Expired lockout clears attempts and admits fresh.
    assert_eq!(
        shared
            .record_rate_hit(&lock_key, window, 2, cooldown, 100)
            .await
            .expect("hit after lockout expiry"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );

    // Pop frees one slot; pop on a missing key is a no-op.
    let pop_key = key("pop");
    shared.set_test_now(Some(at(500)));
    shared
        .record_rate_hit(&pop_key, window, 2, None, 100)
        .await
        .expect("pop first");
    shared.set_test_now(Some(at(501)));
    shared
        .record_rate_hit(&pop_key, window, 2, None, 100)
        .await
        .expect("pop second");
    shared.set_test_now(Some(at(502)));
    assert!(matches!(
        shared
            .record_rate_hit(&pop_key, window, 2, None, 100)
            .await
            .expect("pop exceeded"),
        RateHitOutcome::Exceeded { .. }
    ));
    shared.set_test_now(Some(at(503)));
    shared
        .pop_rate_attempt(&key("missing"), window)
        .await
        .expect("pop missing");
    shared.set_test_now(Some(at(503)));
    shared
        .pop_rate_attempt(&pop_key, window)
        .await
        .expect("pop existing");
    shared.set_test_now(Some(at(504)));
    assert_eq!(
        shared
            .record_rate_hit(&pop_key, window, 2, None, 100)
            .await
            .expect("hit after pop"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );

    // Reset deletes the row; the next hit inserts fresh.
    shared.reset_rate_key(&pop_key).await.expect("reset");
    shared
        .reset_rate_key(&key("missing"))
        .await
        .expect("reset missing");
    shared.set_test_now(Some(at(505)));
    assert_eq!(
        shared
            .record_rate_hit(&pop_key, window, 2, None, 100)
            .await
            .expect("hit after reset"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );

    // Dual recording: both survive at cap=2; at cap=1 neither persists.
    let dual_spec = |max_attempts: u32| RateHitSpec {
        window,
        max_attempts,
        cooldown: None,
    };
    let dual_a = key("dual_a");
    let dual_b = key("dual_b");
    let dual_c = key("dual_c");
    shared.set_test_now(Some(at(600)));
    assert_eq!(
        shared
            .record_rate_hits_dual(&dual_a, dual_spec(1), &dual_b, dual_spec(1), 2)
            .await
            .expect("dual at cap=2"),
        DualRateHitOutcome::Admitted
    );
    shared.set_test_now(Some(at(601)));
    assert!(matches!(
        shared
            .record_rate_hit(&dual_a, window, 1, None, 2)
            .await
            .expect("dual_a re-hit"),
        RateHitOutcome::Exceeded { .. }
    ));
    assert!(matches!(
        shared
            .record_rate_hit(&dual_b, window, 1, None, 2)
            .await
            .expect("dual_b re-hit"),
        RateHitOutcome::Exceeded { .. }
    ));
    shared.reset_rate_key(&dual_a).await.expect("clear dual_a");
    shared.reset_rate_key(&dual_b).await.expect("clear dual_b");
    shared.set_test_now(Some(at(610)));
    assert_eq!(
        shared
            .record_rate_hits_dual(&dual_a, dual_spec(5), &dual_b, dual_spec(5), 1)
            .await
            .expect("dual at cap=1"),
        DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
    );
    shared.set_test_now(Some(at(611)));
    assert_eq!(
        shared
            .record_rate_hit(&dual_a, window, 5, None, 10)
            .await
            .expect("dual_a after failed dual"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    assert_eq!(
        shared
            .record_rate_hit(&dual_b, window, 5, None, 10)
            .await
            .expect("dual_b after failed dual"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.reset_rate_key(&dual_a).await.expect("clear dual_a");
    shared.reset_rate_key(&dual_b).await.expect("clear dual_b");

    // Equal keys charge once, using the first spec (second max=1 ignored).
    let dual_eq = key("dual_eq");
    shared.set_test_now(Some(at(615)));
    assert_eq!(
        shared
            .record_rate_hits_dual(&dual_eq, dual_spec(2), &dual_eq, dual_spec(1), 10)
            .await
            .expect("equal-keys dual"),
        DualRateHitOutcome::Admitted
    );
    shared.set_test_now(Some(at(616)));
    assert_eq!(
        shared
            .record_rate_hit(&dual_eq, window, 2, None, 10)
            .await
            .expect("second charge after equal-keys dual"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared.set_test_now(Some(at(617)));
    assert!(matches!(
        shared
            .record_rate_hit(&dual_eq, window, 2, None, 10)
            .await
            .expect("third charge after equal-keys dual"),
        RateHitOutcome::Exceeded { .. }
    ));
    shared
        .reset_rate_key(&dual_eq)
        .await
        .expect("clear dual_eq");

    // Evaluation precedes capacity: an at-max first key rejects as
    // FirstRejected(Exceeded) even when the second new key cannot claim
    // the full cap.
    let prec_a = key("dual_prec_a");
    let prec_b = key("dual_prec_b");
    shared.set_test_now(Some(at(618)));
    shared
        .record_rate_hit(&prec_a, window, 1, None, 10)
        .await
        .expect("seed prec_a");
    shared.set_test_now(Some(at(619)));
    assert!(matches!(
        shared
            .record_rate_hits_dual(&prec_a, dual_spec(1), &prec_b, dual_spec(5), 1)
            .await
            .expect("precedence dual"),
        DualRateHitOutcome::FirstRejected(RateHitRejection::Exceeded(_))
    ));
    shared.set_test_now(Some(at(619)));
    assert_eq!(
        shared
            .record_rate_hit(&prec_b, window, 5, None, 10)
            .await
            .expect("prec_b after precedence dual"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared.reset_rate_key(&prec_a).await.expect("clear prec_a");
    shared.reset_rate_key(&prec_b).await.expect("clear prec_b");

    // A rolled-back dual cannot erase a concurrent legitimate charge:
    // seed one attempt on dual_a, race a single charge against a dual
    // that fails capacity on dual_c, then dual_a holds exactly two.
    shared.set_test_now(Some(at(620)));
    shared
        .record_rate_hit(&dual_a, window, 10, None, 10)
        .await
        .expect("seed dual_a");
    shared.set_test_now(Some(at(621)));
    let concurrent = {
        let shared = shared.clone();
        let dual_a = dual_a.clone();
        tokio::spawn(async move {
            shared
                .record_rate_hit(&dual_a, window, 2, None, 10)
                .await
                .expect("concurrent charge")
        })
    };
    assert_eq!(
        shared
            .record_rate_hits_dual(&dual_a, dual_spec(10), &dual_c, dual_spec(10), 1)
            .await
            .expect("racing dual"),
        DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
    );
    assert!(matches!(
        concurrent.await.expect("concurrent task"),
        RateHitOutcome::Admitted { .. }
    ));
    shared.set_test_now(Some(at(622)));
    assert!(matches!(
        shared
            .record_rate_hit(&dual_a, window, 2, None, 10)
            .await
            .expect("dual_a after race"),
        RateHitOutcome::Exceeded { .. }
    ));
    shared.reset_rate_key(&dual_a).await.expect("clear dual_a");
    shared.reset_rate_key(&dual_c).await.expect("clear dual_c");

    // Claims: first wins, replay loses, an expired row can be reclaimed.
    let hash: [u8; 32] = sha2::Sha256::digest(format!("claim_{suffix}").as_bytes()).into();
    let future = Utc::now() + Duration::from_secs(3600);
    assert!(shared.claim_oauth_state(hash, future).await.expect("claim"));
    assert!(
        !shared
            .claim_oauth_state(hash, future)
            .await
            .expect("claim replay")
    );
    let stale_hash: [u8; 32] = sha2::Sha256::digest(format!("stale_{suffix}").as_bytes()).into();
    let past = Utc::now() - Duration::from_secs(3600);
    assert!(
        !shared
            .claim_oauth_state(stale_hash, past)
            .await
            .expect("claim expired incoming")
    );
    assert!(
        shared
            .claim_oauth_state(stale_hash, Utc::now() + chrono::Duration::milliseconds(100))
            .await
            .expect("claim stale")
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        shared
            .claim_oauth_state(stale_hash, future)
            .await
            .expect("reclaim stale")
    );
    assert!(
        !shared
            .claim_oauth_state(stale_hash, future)
            .await
            .expect("claim after reclaim")
    );

    // Prune removes expired window and claim rows; a second prune finds none.
    let prune_key = key("prune");
    shared.set_test_now(Some(base - chrono::Duration::hours(1)));
    shared
        .record_rate_hit(&prune_key, Duration::from_secs(10), 5, None, 100)
        .await
        .expect("record prunable");
    let prunable_hash: [u8; 32] =
        sha2::Sha256::digest(format!("prunable_{suffix}").as_bytes()).into();
    assert!(
        shared
            .claim_oauth_state(
                prunable_hash,
                Utc::now() + chrono::Duration::milliseconds(100)
            )
            .await
            .expect("claim prunable")
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    shared.set_test_now(None);
    let pruned = shared.prune_expired().await.expect("prune");
    assert!(pruned >= 2, "expected at least 2 pruned rows, got {pruned}");
    shared.set_test_now(None);
    assert_eq!(shared.prune_expired().await.expect("prune again"), 0);
    shared.set_test_now(None);
    assert_eq!(
        shared
            .record_rate_hit(&prune_key, window, 5, None, 100)
            .await
            .expect("hit after prune"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );

    for name in ["expired", "cap", "lock", "pop", "prune"] {
        let _ = shared.reset_rate_key(&key(name)).await;
    }
}

async fn assert_shared_state_cross_instance(
    store_a: &dyn DatabaseStore,
    store_b: &dyn DatabaseStore,
) {
    let _guard = SHARED_STATE_LOCK.lock().await;
    let suffix = Uuid::new_v4();
    let shared_a: std::sync::Arc<dyn SharedStateStore> = store_a.shared_state_store();
    let shared_b: std::sync::Arc<dyn SharedStateStore> = store_b.shared_state_store();
    let window = Duration::from_secs(60);

    // (1) Budget sharing: spend through store A's limiter, store B rejects.
    let config = RateLimitConfig {
        enabled: true,
        max_attempts: 2,
        window_secs: 60,
        login_cooldown_secs: 60,
    };
    let limiter_a = RateLimiter::with_config(config.clone(), shared_a.clone())
        .expect("valid rate limit config");
    let limiter_b =
        RateLimiter::with_config(config, shared_b.clone()).expect("valid rate limit config");
    let budget_key = format!("xinst_{suffix}_budget");
    assert!(limiter_a.allow(&budget_key, 2, window).await);
    assert!(limiter_a.allow(&budget_key, 2, window).await);
    assert!(
        !limiter_b.allow(&budget_key, 2, window).await,
        "store B must see store A's spend"
    );
    limiter_b
        .reset(&budget_key)
        .await
        .expect("reset budget key via B");
    assert!(limiter_b.allow(&budget_key, 2, window).await);
    limiter_b
        .reset(&budget_key)
        .await
        .expect("reset budget key cleanup");

    // (2) OAuth single-use across instances.
    let oauth_cfg = OAuthConfig {
        state_secret: "01234567890123456789012345678901".to_string(),
        ..Default::default()
    };
    let mgr_a = OAuthStateManager::new(&oauth_cfg, false, shared_a.clone());
    let mgr_b = OAuthStateManager::new(&oauth_cfg, false, shared_b.clone());
    let (token, set_cookie) = mgr_a
        .create_state("google", "verifier", None)
        .expect("create state");
    mgr_a
        .validate(&set_cookie, &token, "google")
        .await
        .expect("first validate claims the state");
    let replay_err = mgr_b
        .validate(&set_cookie, &token, "google")
        .await
        .unwrap_err();
    assert!(matches!(
        replay_err,
        metal_auth::AppError::OAuthStateInvalid
    ));
    assert!(!format!("{replay_err}").contains(&token));
    assert!(!format!("{replay_err:?}").contains(&token));

    // (3) Concurrent claim: exactly one winner across both handles.
    let claim_hash: [u8; 32] =
        sha2::Sha256::digest(format!("xinst_claim_{suffix}").as_bytes()).into();
    let claim_expiry = Utc::now() + Duration::from_secs(3600);
    let mut handles = Vec::new();
    for i in 0..16 {
        let shared = if i % 2 == 0 {
            shared_a.clone()
        } else {
            shared_b.clone()
        };
        handles.push(tokio::spawn(async move {
            shared
                .claim_oauth_state(claim_hash, claim_expiry)
                .await
                .expect("concurrent claim")
        }));
    }
    let mut wins = 0u32;
    for handle in handles {
        if handle.await.expect("claim task") {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "exactly one concurrent claim may win");
    shared_a.set_test_now(Some(Utc::now() + chrono::Duration::days(365)));

    // (4) Capacity and prune sanity across instances (synthetic times).
    shared_a.prune_expired().await.expect("clear shared rows");
    let base = Utc::now();
    let at = |secs: i64| base + chrono::Duration::seconds(secs);
    let expired_key = format!("xinst_{suffix}_expired");
    let cap1_key = format!("xinst_{suffix}_cap1");
    let cap2_key = format!("xinst_{suffix}_cap2");
    shared_a.set_test_now(Some(at(0)));
    assert_eq!(
        shared_a
            .record_rate_hit(&expired_key, Duration::from_secs(10), 5, None, 100)
            .await
            .expect("record expired row"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_b.set_test_now(Some(at(11)));
    assert!(
        shared_b
            .prune_expired()
            .await
            .expect("cross-instance prune")
            >= 1
    );
    shared_b.set_test_now(Some(at(11)));
    assert_eq!(
        shared_b
            .record_rate_hit(&cap1_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record cap1 at cap=1 after prune"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(11)));
    // Over capacity through the other instance: admitted by evicting
    // cap1, and instance B then observes cap1 as newly inserted again.
    assert_eq!(
        shared_a
            .record_rate_hit(&cap2_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("record cap2 over capacity"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_b.set_test_now(Some(at(12)));
    assert_eq!(
        shared_b
            .record_rate_hit(&cap1_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("re-hit evicted cap1 via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(12)));
    assert_eq!(
        shared_a
            .record_rate_hit(&cap1_key, Duration::from_secs(10), 5, None, 1)
            .await
            .expect("existing cap1 via first instance"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared_a.set_test_now(Some(at(31_536_000)));

    // All-locked residue across instances: no evictable row, so a new key
    // exhausts and the locked row survives on the other instance too.
    shared_a
        .prune_expired()
        .await
        .expect("clear rows for all-locked leg");
    shared_b.set_test_now(Some(at(100)));
    assert!(matches!(
        shared_b
            .record_rate_hit(
                &cap1_key,
                Duration::from_secs(60),
                0,
                Some(Duration::from_secs(300)),
                1,
            )
            .await
            .expect("seed locked row via second instance"),
        RateHitOutcome::Lockout { .. }
    ));
    shared_a.set_test_now(Some(at(101)));
    assert_eq!(
        shared_a
            .record_rate_hit(&cap2_key, Duration::from_secs(60), 5, None, 1)
            .await
            .expect("record over all-locked capacity"),
        RateHitOutcome::CapacityExhausted
    );
    shared_b.set_test_now(Some(at(102)));
    assert!(matches!(
        shared_b
            .record_rate_hit(&cap1_key, Duration::from_secs(60), 5, None, 1)
            .await
            .expect("re-hit locked row via second instance"),
        RateHitOutcome::Lockout { .. }
    ));
    shared_a.set_test_now(Some(at(31_536_000)));

    // Survivor selection across instances: with two unlocked candidates
    // at capacity, the soonest-expiring row is the victim and the
    // later-expiring row keeps its counter.
    shared_a
        .prune_expired()
        .await
        .expect("clear rows for survivor leg");
    let early_key = format!("xinst_{suffix}_early");
    let late_key = format!("xinst_{suffix}_late");
    let fresh_key = format!("xinst_{suffix}_fresh");
    shared_a.set_test_now(Some(at(200)));
    assert_eq!(
        shared_a
            .record_rate_hit(&early_key, Duration::from_secs(10), 5, None, 2)
            .await
            .expect("record early-expiring candidate via first instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_b.set_test_now(Some(at(201)));
    assert_eq!(
        shared_b
            .record_rate_hit(&late_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("record late-expiring candidate via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(202)));
    assert_eq!(
        shared_a
            .record_rate_hit(&fresh_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("record fresh row over capacity via first instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_b.set_test_now(Some(at(203)));
    assert_eq!(
        shared_b
            .record_rate_hit(&late_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("re-hit surviving candidate via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared_b.set_test_now(Some(at(204)));
    assert_eq!(
        shared_b
            .record_rate_hit(&early_key, Duration::from_secs(10), 5, None, 2)
            .await
            .expect("re-hit evicted candidate via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(31_536_000)));

    // Tie-break: equal expiries evict the smallest key.
    shared_a
        .prune_expired()
        .await
        .expect("clear rows for tie-break leg");
    let tie_a_key = format!("xinst_{suffix}_tie_a");
    let tie_b_key = format!("xinst_{suffix}_tie_b");
    let tie_fresh_key = format!("xinst_{suffix}_tie_fresh");
    shared_b.set_test_now(Some(at(300)));
    assert_eq!(
        shared_b
            .record_rate_hit(&tie_b_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("record tie candidate b via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(300)));
    assert_eq!(
        shared_a
            .record_rate_hit(&tie_a_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("record tie candidate a via first instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_a.set_test_now(Some(at(301)));
    assert_eq!(
        shared_a
            .record_rate_hit(&tie_fresh_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("record fresh row over tied capacity"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );
    shared_b.set_test_now(Some(at(302)));
    assert_eq!(
        shared_b
            .record_rate_hit(&tie_b_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("re-hit tie survivor via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: false
        }
    );
    shared_b.set_test_now(Some(at(303)));
    assert_eq!(
        shared_b
            .record_rate_hit(&tie_a_key, Duration::from_secs(60), 5, None, 2)
            .await
            .expect("re-hit evicted tie candidate via second instance"),
        RateHitOutcome::Admitted {
            newly_inserted: true
        }
    );

    for key in [
        &expired_key,
        &cap1_key,
        &cap2_key,
        &early_key,
        &late_key,
        &fresh_key,
        &tie_a_key,
        &tie_b_key,
        &tie_fresh_key,
    ] {
        let _ = shared_a.reset_rate_key(key).await;
    }
}

async fn assert_get_user_by_email_case_insensitive(
    store: &dyn DatabaseStore,
    expect_transaction_not_supported: bool,
) {
    let email = format!("store_ci_{}@example.com", Uuid::new_v4());
    let user = store
        .users()
        .create_user(&email, "hash")
        .await
        .expect("create user");

    let upper = email.to_uppercase();
    let mixed: String = email
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    for variant in [&upper, &mixed, &format!("  {email}  ")] {
        let fetched = store
            .users()
            .get_user_by_email(variant)
            .await
            .expect("fetch by email variant")
            .expect("user exists");
        assert_eq!(fetched.id, user.id);
    }

    let tx_res = store.begin().await;
    match tx_res {
        Ok(mut tx) => {
            assert!(
                !expect_transaction_not_supported,
                "backend ran transactions but the caller expected a TransactionNotSupported rejection"
            );
            for variant in [&upper, &mixed, &format!("  {email}  ")] {
                let in_tx = tx
                    .users()
                    .get_user_by_email(variant)
                    .await
                    .expect("fetch by email in tx")
                    .expect("user exists");
                assert_eq!(in_tx.id, user.id);
            }
            tx.rollback().await.expect("rollback tx");
        }
        Err(metal_auth::AppError::TransactionNotSupported) => {
            assert!(
                expect_transaction_not_supported,
                "backend rejected begin() with TransactionNotSupported but the caller expected transactions to run"
            );
        }
        Err(e) => panic!("unexpected error beginning tx: {:?}", e),
    }

    let unknown = format!("unknown_{}@example.com", Uuid::new_v4());
    let missing = store
        .users()
        .get_user_by_email(&unknown)
        .await
        .expect("fetch unknown email");
    assert!(missing.is_none());

    let _ = store.users().delete_user(user.id).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// PostgreSQL Store Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_email_uniqueness_is_case_insensitive_and_accent_sensitive() {
    let app = setup_test_app().await.expect("test app initialization");
    let store = app.state.store();

    let suffix = Uuid::new_v4();
    let plain = format!("jose_{suffix}@example.com");
    let user = store
        .users()
        .create_user(&plain, "hash")
        .await
        .expect("create plain user");

    let collision = store
        .users()
        .create_user(&plain.to_uppercase(), "hash")
        .await
        .unwrap_err();
    assert!(
        matches!(collision, metal_auth::AppError::EmailAlreadyExists),
        "the LOWER(email) unique index must fold case, got {:?}",
        collision
    );

    let accented = format!("josé_{suffix}@example.com");
    let distinct = store
        .users()
        .create_user(&accented, "hash")
        .await
        .expect("accent-sensitive equality must not collapse jose and josé");
    assert_ne!(distinct.id, user.id);
    assert_eq!(distinct.email, accented);

    let fetched = store
        .users()
        .get_user_by_email(&accented)
        .await
        .expect("fetch accented email")
        .expect("accented user present");
    assert_eq!(fetched.id, distinct.id);

    let _ = store.users().delete_user(distinct.id).await;
    let _ = store.users().delete_user(user.id).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_backend_and_ping() {
    let app = setup_test_app().await.expect("test app initialization");
    let store = app.state.store();

    assert_eq!(store.backend(), DatabaseBackend::Postgres);
    assert!(store.ping().await.is_ok());
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_users_lifecycle() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_users_lifecycle(app.state.store().as_ref(), false).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_sessions_lifecycle() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_sessions_lifecycle(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_tokens_lifecycle() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_tokens_lifecycle(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_two_factor_token_round_trip() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_two_factor_token_round_trip(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_outbox_lifecycle() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_outbox_lifecycle(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_transaction_commit_and_rollback() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_transaction_commit_and_rollback(app.state.store().as_ref(), false).await;

    let store_arc: std::sync::Arc<dyn DatabaseStore> = app.state.store().clone();
    // No email sender is passed to `new_with_store`, so disable the required-verification
    // guard on this local clone only (matching the other senderless fixtures).
    let mut config = app.state.config.clone();
    config.auth.require_email_verification = false;
    let custom_state = metal_auth::AppState::new_with_store(store_arc.clone(), config)
        .expect("AppState::new_with_store");
    assert_eq!(custom_state.store().backend(), DatabaseBackend::Postgres);
    assert!(custom_state.store().ping().await.is_ok());
}

#[cfg(feature = "mysql")]
fn mysql_test_config() -> metal_auth::Config {
    metal_auth::Config {
        database_url: "mysql://user:pass@localhost:3306/metal_auth_test".into(),
        backend: DatabaseBackend::Mysql,
        mongo: None,
        port: 3000,
        allowed_origins: vec![],
        allowed_methods: vec!["GET".into()],
        allowed_headers: vec!["Content-Type".into()],
        max_connections: 5,
        min_connections: 1,
        base_url: "https://example.com".into(),
        email_dispatch_timeout: Duration::from_secs(10),
        async_email_dispatch: true,
        outbox_poll_interval: Duration::from_millis(50),
        outbox_batch_size: 50,
        outbox_max_retries: 5,
        outbox_initial_backoff: Duration::from_secs(1),
        outbox_max_backoff: Duration::from_secs(300),
        outbox_sent_retention: Duration::from_secs(7 * 24 * 3600),
        session: metal_auth::SessionConfig::default(),
        rate_limit: metal_auth::RateLimitConfig::default(),
        oauth: metal_auth::OAuthConfig::default(),
        totp: metal_auth::TotpConfig::default(),
        auth: metal_auth::AppConfig {
            // No sender in this fixture.
            require_email_verification: false,
            ..Default::default()
        },
        trust_proxy_hops: 0,
    }
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn new_with_store_accepts_mysql_store() {
    let pool = sqlx::MySqlPool::connect_lazy("mysql://user:pass@localhost:3306/metal_auth_test")
        .expect("lazy mysql pool");
    let store: std::sync::Arc<dyn DatabaseStore> =
        std::sync::Arc::new(metal_auth::MySqlStore::new(pool));
    let state = metal_auth::AppState::new_with_store(store, mysql_test_config())
        .expect("mysql store construction");
    assert_eq!(state.store().backend(), DatabaseBackend::Mysql);
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_oauth_round_trip() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_oauth_round_trip(app.state.store().as_ref(), false).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_totp_upsert_enabled_row_rejected() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_totp_upsert_enabled_row_rejected(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_get_user_by_email_case_insensitive() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_get_user_by_email_case_insensitive(app.state.store().as_ref(), false).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_pg_clock_advance_during_lock_wait_cannot_shrink_lockout() {
    let app = setup_test_app().await.expect("test app initialization");
    let url = app.state.config.database_url.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .min_connections(1)
        .connect(&url)
        .await
        .expect("postgres pool");
    let store = metal_auth::PostgresStore::new(pool.clone());
    let shared = store.shared_state_store();
    let key = format!("heldlock_{}", Uuid::new_v4());
    let base = Utc::now();
    shared.set_test_now(Some(base));
    shared
        .record_rate_hit(&key, Duration::from_secs(60), 5, None, 10)
        .await
        .expect("seed held-lock row");

    // Hold the row lock from a raw transaction; the recording below
    // must sample its clock only after that lock is released.
    let mut holder = pool.begin().await.expect("holder tx");
    sqlx::query("SELECT key FROM rate_limit_windows WHERE key = $1 FOR UPDATE")
        .bind(&key)
        .fetch_one(&mut *holder)
        .await
        .expect("holder lock");
    let waiting = {
        let shared = shared.clone();
        let key = key.clone();
        tokio::spawn(async move {
            shared
                .record_rate_hit(
                    &key,
                    Duration::from_secs(60),
                    0,
                    Some(Duration::from_secs(300)),
                    10,
                )
                .await
                .expect("waiting hit")
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    shared.set_test_now(Some(base + chrono::Duration::seconds(100)));
    holder.commit().await.expect("holder commit");
    assert_eq!(
        waiting.await.expect("waiting task"),
        RateHitOutcome::Lockout {
            retry_after_secs: 300,
            newly_inserted: false
        }
    );
    assert_eq!(
        shared
            .remaining_cooldown(&key)
            .await
            .expect("cooldown lookup"),
        Some(300)
    );
    shared
        .reset_rate_key(&key)
        .await
        .expect("clear held-lock row");
    shared.set_test_now(None);
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_store_shared_state_lifecycle() {
    let app = setup_test_app().await.expect("test app initialization");
    assert_shared_state_lifecycle(app.state.store().as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_store_shared_state_cross_instance() {
    let app = setup_test_app().await.expect("test app initialization");
    let store_a = app.state.store();
    let url = app.state.config.database_url.clone();
    let pool_b = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .min_connections(1)
        .connect(&url)
        .await
        .expect("second postgres pool");
    let store_b = metal_auth::PostgresStore::new(pool_b);
    assert_shared_state_cross_instance(store_a.as_ref(), &store_b).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// MySQL Store Contract Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "mysql")]
async fn get_mysql_store() -> Option<metal_auth::MySqlStore> {
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    let url = std::env::var("MYSQL_DATABASE_URL")
        .or_else(|_| std::env::var("MYSQL_URL"))
        .unwrap_or_else(|_| panic!("MYSQL_DATABASE_URL unset for the mysql target"));
    if !url.starts_with("mysql://") {
        panic!("MYSQL_DATABASE_URL must be a mysql:// URL for the mysql target");
    }
    let opts = metal_auth::db::DbPoolOptions {
        max_connections: 5,
        min_connections: 1,
        acquire_timeout: Duration::from_secs(3),
        max_retries: 1,
        ..Default::default()
    };
    let pool = metal_auth::db::init_mysql_pool_with_options(&url, opts)
        .await
        .expect("get_mysql_store: connect or migrate failed; a failure, not a skip");
    Some(metal_auth::MySqlStore::new(pool))
}

#[cfg(feature = "mysql")]
mod mysql_contract_tests {
    use super::*;

    #[tokio::test]
    async fn test_mysql_users_lifecycle() {
        let Some(store) = get_mysql_store().await else {
            eprintln!("skipping test_mysql_users_lifecycle: MYSQL_DATABASE_URL not set");
            return;
        };
        assert_users_lifecycle(&store, false).await;
    }

    #[tokio::test]
    async fn test_mysql_sessions_lifecycle() {
        let Some(store) = get_mysql_store().await else {
            eprintln!("skipping test_mysql_sessions_lifecycle: MYSQL_DATABASE_URL not set");
            return;
        };
        assert_sessions_lifecycle(&store).await;
    }

    #[tokio::test]
    async fn test_mysql_tokens_lifecycle() {
        let Some(store) = get_mysql_store().await else {
            eprintln!("skipping test_mysql_tokens_lifecycle: MYSQL_DATABASE_URL not set");
            return;
        };
        assert_tokens_lifecycle(&store).await;
    }

    #[tokio::test]
    async fn test_mysql_two_factor_token_round_trip() {
        let Some(store) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_two_factor_token_round_trip: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        assert_two_factor_token_round_trip(&store).await;
    }

    #[tokio::test]
    async fn test_mysql_outbox_lifecycle() {
        let Some(store) = get_mysql_store().await else {
            eprintln!("skipping test_mysql_outbox_lifecycle: MYSQL_DATABASE_URL not set");
            return;
        };
        assert_outbox_lifecycle(&store).await;
    }

    #[tokio::test]
    async fn test_mysql_transaction_commit_and_rollback() {
        let Some(store) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_transaction_commit_and_rollback: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        assert_transaction_commit_and_rollback(&store, false).await;
    }

    #[tokio::test]
    async fn test_mysql_oauth_round_trip() {
        let Some(store) = get_mysql_store().await else {
            eprintln!("skipping test_mysql_oauth_round_trip: MYSQL_DATABASE_URL not set");
            return;
        };
        assert_oauth_round_trip(&store, false).await;
    }

    #[tokio::test]
    async fn test_mysql_totp_upsert_enabled_row_rejected() {
        let Some(store) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_totp_upsert_enabled_row_rejected: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        assert_totp_upsert_enabled_row_rejected(&store).await;
    }

    #[tokio::test]
    async fn test_mysql_get_user_by_email_case_insensitive() {
        let Some(store) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_get_user_by_email_case_insensitive: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        assert_get_user_by_email_case_insensitive(&store, false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_mysql_clock_advance_during_lock_wait_cannot_shrink_lockout() {
        let Some(store) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_clock_advance_during_lock_wait: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        let shared = store.shared_state_store();
        let key = format!("heldlock_{}", Uuid::new_v4());
        let base = Utc::now();
        shared.set_test_now(Some(base));
        shared
            .record_rate_hit(&key, Duration::from_secs(60), 5, None, 10)
            .await
            .expect("seed held-lock row");

        let mut holder = store.pool().begin().await.expect("holder tx");
        sqlx::query("SELECT `key` FROM rate_limit_windows WHERE `key` = ? FOR UPDATE")
            .bind(&key)
            .fetch_one(&mut *holder)
            .await
            .expect("holder lock");
        let waiting = {
            let shared = shared.clone();
            let key = key.clone();
            tokio::spawn(async move {
                shared
                    .record_rate_hit(
                        &key,
                        Duration::from_secs(60),
                        0,
                        Some(Duration::from_secs(300)),
                        10,
                    )
                    .await
                    .expect("waiting hit")
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        shared.set_test_now(Some(base + chrono::Duration::seconds(100)));
        holder.commit().await.expect("holder commit");
        assert_eq!(
            waiting.await.expect("waiting task"),
            RateHitOutcome::Lockout {
                retry_after_secs: 300,
                newly_inserted: false
            }
        );
        assert_eq!(
            shared
                .remaining_cooldown(&key)
                .await
                .expect("cooldown lookup"),
            Some(300)
        );
        shared
            .reset_rate_key(&key)
            .await
            .expect("clear held-lock row");
        shared.set_test_now(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_mysql_shared_state_cross_instance() {
        let Some(store_a) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_shared_state_cross_instance: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        let Some(store_b) = get_mysql_store().await else {
            eprintln!(
                "skipping test_mysql_shared_state_cross_instance: MYSQL_DATABASE_URL not set"
            );
            return;
        };
        assert_shared_state_lifecycle(&store_a).await;
        assert_shared_state_cross_instance(&store_a, &store_b).await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// MongoDB Store Contract Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "mongodb")]
async fn get_mongo_store() -> Option<common::MongoTestFixture> {
    if std::env::var("TEST_SKIP_DOTENV").is_err() {
        dotenvy::dotenv().ok();
    }
    let url = std::env::var("MONGODB_URI")
        .or_else(|_| std::env::var("MONGODB_URL"))
        .or_else(|_| std::env::var("MONGO_URL"))
        .unwrap_or_else(|_| panic!("MONGODB_URI unset for the mongo target"));
    if !url.starts_with("mongodb://") && !url.starts_with("mongodb+srv://") {
        panic!("MONGODB_URI must be a mongodb:// URL for the mongo target");
    }
    let db_name = common::mongo_test_database_name();
    let allow_standalone = std::env::var("MONGO_ALLOW_NON_TRANSACTIONAL_STANDALONE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let mut client_options = mongodb::options::ClientOptions::parse(&url)
        .await
        .expect("store_integration: connect failed; a failure, not a skip");
    client_options.connect_timeout = Some(Duration::from_secs(3));
    client_options.server_selection_timeout = Some(Duration::from_secs(3));
    let client = mongodb::Client::with_options(client_options)
        .expect("store_integration: client build failed; a failure, not a skip");
    let db = client.database(&db_name);
    db.run_command(mongodb::bson::doc! { "ping": 1 })
        .await
        .expect("store_integration: ping failed; a failure, not a skip");

    let hello_doc = db
        .run_command(mongodb::bson::doc! { "hello": 1 })
        .await
        .expect("store_integration: hello failed; a failure, not a skip");
    let is_replica_set = hello_doc.contains_key("setName")
        || hello_doc
            .get_str("msg")
            .map(|m| m == "isdbgrid")
            .unwrap_or(false);

    metal_auth::db::mongo::indexes::ensure_indexes(&db)
        .await
        .expect("Failed to create mongo indexes for store contract test");

    let store =
        metal_auth::MongoStore::new(client.clone(), &db_name, is_replica_set, allow_standalone);
    let guard = common::MongoTestGuard::new(client, db_name);
    Some(common::MongoTestFixture::new(store, guard))
}

#[cfg(feature = "mongodb")]
mod mongo_contract_tests {
    use super::*;

    #[tokio::test]
    async fn test_mongo_users_lifecycle() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_users_lifecycle: MONGODB_URI not set");
            return;
        };
        assert_users_lifecycle(
            &fixture.store,
            !fixture.store.is_replica_set() && !fixture.store.allow_non_transactional_standalone(),
        )
        .await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_sessions_lifecycle() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_sessions_lifecycle: MONGODB_URI not set");
            return;
        };
        assert_sessions_lifecycle(&fixture.store).await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_tokens_lifecycle() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_tokens_lifecycle: MONGODB_URI not set");
            return;
        };
        assert_tokens_lifecycle(&fixture.store).await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_two_factor_token_round_trip() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_two_factor_token_round_trip: MONGODB_URI not set");
            return;
        };
        assert_two_factor_token_round_trip(&fixture.store).await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_outbox_lifecycle() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_outbox_lifecycle: MONGODB_URI not set");
            return;
        };
        assert_outbox_lifecycle(&fixture.store).await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_transaction_commit_and_rollback() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_transaction_commit_and_rollback: MONGODB_URI not set");
            return;
        };
        assert_transaction_commit_and_rollback(
            &fixture.store,
            !fixture.store.is_replica_set() && !fixture.store.allow_non_transactional_standalone(),
        )
        .await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_oauth_round_trip() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_oauth_round_trip: MONGODB_URI not set");
            return;
        };
        assert_oauth_round_trip(
            &fixture.store,
            !fixture.store.is_replica_set() && !fixture.store.allow_non_transactional_standalone(),
        )
        .await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_totp_upsert_enabled_row_rejected() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_totp_upsert_enabled_row_rejected: MONGODB_URI not set");
            return;
        };
        assert_totp_upsert_enabled_row_rejected(&fixture.store).await;
        fixture.teardown().await;
    }

    #[tokio::test]
    async fn test_mongo_get_user_by_email_case_insensitive() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!(
                "skipping test_mongo_get_user_by_email_case_insensitive: MONGODB_URI not set"
            );
            return;
        };
        assert_get_user_by_email_case_insensitive(
            &fixture.store,
            !fixture.store.is_replica_set() && !fixture.store.allow_non_transactional_standalone(),
        )
        .await;
        fixture.teardown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_mongo_shared_state_cross_instance() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping test_mongo_shared_state_cross_instance: MONGODB_URI not set");
            return;
        };
        let url = std::env::var("MONGODB_URI")
            .or_else(|_| std::env::var("MONGODB_URL"))
            .or_else(|_| std::env::var("MONGO_URL"))
            .unwrap_or_else(|_| panic!("MONGODB_URI unset for the mongo target"));
        let db_name = fixture
            .guard
            .database_name()
            .expect("mongo fixture database name");
        let allow_standalone = std::env::var("MONGO_ALLOW_NON_TRANSACTIONAL_STANDALONE")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        let mut client_options = mongodb::options::ClientOptions::parse(&url)
            .await
            .expect("mongo cross-instance: connect failed");
        client_options.connect_timeout = Some(Duration::from_secs(3));
        client_options.server_selection_timeout = Some(Duration::from_secs(3));
        let client_b = mongodb::Client::with_options(client_options)
            .expect("mongo cross-instance: client build failed");
        let db_b = client_b.database(&db_name);
        metal_auth::db::mongo::indexes::ensure_indexes(&db_b)
            .await
            .expect("mongo cross-instance: ensure indexes");
        let store_b = metal_auth::MongoStore::new(
            client_b,
            &db_name,
            fixture.store.is_replica_set(),
            allow_standalone,
        );
        assert_shared_state_lifecycle(&fixture.store).await;
        assert_shared_state_cross_instance(&fixture.store, &store_b).await;
        fixture.teardown().await;
    }

    async fn capacity_counter_count(store: &metal_auth::MongoStore) -> Option<i64> {
        let doc = store
            .db()
            .collection::<mongodb::bson::Document>(
                metal_auth::db::mongo::indexes::RATE_LIMIT_CAPACITY_COLLECTION,
            )
            .find_one(mongodb::bson::doc! { "_id": "capacity" })
            .await
            .expect("read capacity counter");
        doc.and_then(|doc| doc.get_i64("count").ok())
    }

    async fn physical_window_count(store: &metal_auth::MongoStore) -> u64 {
        store
            .db()
            .collection::<mongodb::bson::Document>(
                metal_auth::db::mongo::indexes::RATE_LIMIT_WINDOWS_COLLECTION,
            )
            .count_documents(mongodb::bson::doc! {})
            .await
            .expect("count window rows")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_counter_reconciles_after_prune_and_reset() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!(
                "skipping mongo_counter_reconciles_after_prune_and_reset: MONGODB_URI not set"
            );
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let key = |name: &str| format!("counter_{suffix}_{name}");
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);
        let window = Duration::from_secs(60);

        // Cap 0 before bootstrap: no counter doc, no movement, no row.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("zero"), window, 5, None, 0)
                .await
                .expect("cap zero hit"),
            RateHitOutcome::CapacityExhausted
        );
        assert_eq!(capacity_counter_count(&fixture.store).await, None);
        assert_eq!(physical_window_count(&fixture.store).await, 0);

        for name in ["k1", "k2"] {
            shared.set_test_now(Some(at(0)));
            assert_eq!(
                shared
                    .record_rate_hit(&key(name), window, 5, None, 10)
                    .await
                    .expect("seed row"),
                RateHitOutcome::Admitted {
                    newly_inserted: true
                }
            );
        }
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("exp"), Duration::from_secs(10), 5, None, 10)
                .await
                .expect("seed expiring row"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(3));
        assert_eq!(physical_window_count(&fixture.store).await, 3);

        // Reset decrements exactly once per actual deletion.
        shared.reset_rate_key(&key("k1")).await.expect("reset k1");
        shared
            .reset_rate_key(&key("k1"))
            .await
            .expect("reset k1 again");
        shared
            .reset_rate_key(&key("missing"))
            .await
            .expect("reset missing");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(2));
        assert_eq!(physical_window_count(&fixture.store).await, 2);

        // Simulate the TTL reaper deleting a row behind the counter's back.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("exp2"), Duration::from_secs(10), 5, None, 10)
                .await
                .expect("seed ttl-drift row"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        fixture
            .store
            .db()
            .collection::<mongodb::bson::Document>(
                metal_auth::db::mongo::indexes::RATE_LIMIT_WINDOWS_COLLECTION,
            )
            .delete_one(mongodb::bson::doc! { "_id": key("exp2") })
            .await
            .expect("simulate ttl delete");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(3));
        assert_eq!(physical_window_count(&fixture.store).await, 2);

        // Prune deletes the expired row and resyncs the counter downward
        // to the physical count, correcting the TTL drift.
        shared.set_test_now(Some(at(11)));
        let pruned = shared.prune_expired().await.expect("prune");
        assert!(pruned >= 1, "expected the expired row pruned, got {pruned}");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));
        assert_eq!(physical_window_count(&fixture.store).await, 1);

        // Eviction decrements: a new key at cap 1 evicts the unlocked row.
        shared.set_test_now(Some(at(11)));
        assert_eq!(
            shared
                .record_rate_hit(&key("k3"), window, 5, None, 1)
                .await
                .expect("record over capacity"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));
        assert_eq!(physical_window_count(&fixture.store).await, 1);

        fixture.teardown().await;
    }

    fn outcome_inserted(outcome: &RateHitOutcome) -> bool {
        match outcome {
            RateHitOutcome::Admitted { newly_inserted }
            | RateHitOutcome::Exceeded { newly_inserted, .. }
            | RateHitOutcome::Lockout { newly_inserted, .. } => *newly_inserted,
            RateHitOutcome::CapacityExhausted => false,
        }
    }

    async fn barrier_first_time_hits(
        shared: std::sync::Arc<dyn SharedStateStore>,
        keys: Vec<String>,
        window: Duration,
        max_attempts: u32,
        cooldown: Option<Duration>,
        max_entries: usize,
    ) -> Vec<RateHitOutcome> {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(keys.len()));
        let mut handles = Vec::new();
        for key in keys {
            let shared = shared.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                shared
                    .record_rate_hit(&key, window, max_attempts, cooldown, max_entries)
                    .await
                    .expect("barrier contender hit")
            }));
        }
        let mut outcomes = Vec::new();
        for handle in handles {
            outcomes.push(handle.await.expect("contender task"));
        }
        outcomes
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_concurrent_first_time_keys_never_exceed_cap() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!(
                "skipping mongo_concurrent_first_time_keys_never_exceed_cap: MONGODB_URI not set"
            );
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);
        let window = Duration::from_secs(60);
        let cooldown = Some(Duration::from_secs(300));

        // Locked seeds fill the cap, so no eviction can matter: 16
        // barrier-started first-time keys must all be refused.
        for cap in [1_usize, 2] {
            let seeds: Vec<String> = (0..cap)
                .map(|i| format!("conc_{suffix}_fill{cap}_{i}"))
                .collect();
            for seed in &seeds {
                shared.set_test_now(Some(at(0)));
                assert!(matches!(
                    shared
                        .record_rate_hit(seed, window, 0, cooldown, 10)
                        .await
                        .expect("seed locked row"),
                    RateHitOutcome::Lockout {
                        newly_inserted: true,
                        ..
                    }
                ));
            }
            assert_eq!(
                capacity_counter_count(&fixture.store).await,
                Some(cap as i64)
            );
            assert_eq!(physical_window_count(&fixture.store).await, cap as u64);

            let keys: Vec<String> = (0..16)
                .map(|i| format!("conc_{suffix}_cap{cap}_{i}"))
                .collect();
            shared.set_test_now(Some(at(0)));
            let outcomes =
                barrier_first_time_hits(shared.clone(), keys.clone(), window, 5, None, cap).await;
            let inserted = outcomes.iter().filter(|o| outcome_inserted(o)).count();
            assert_eq!(
                inserted, 0,
                "cap {cap} with {cap} locked seeds admits no first-time key"
            );
            assert!(
                outcomes
                    .iter()
                    .all(|o| *o == RateHitOutcome::CapacityExhausted),
                "cap {cap} contenders must all be capacity refusals: {outcomes:?}"
            );
            assert_eq!(physical_window_count(&fixture.store).await, cap as u64);
            assert_eq!(
                capacity_counter_count(&fixture.store).await,
                Some(cap as i64)
            );

            for seed in &seeds {
                shared.reset_rate_key(seed).await.expect("clear seed");
            }
            for key in &keys {
                shared.reset_rate_key(key).await.expect("clear contender");
            }
            assert_eq!(capacity_counter_count(&fixture.store).await, Some(0));
            assert_eq!(physical_window_count(&fixture.store).await, 0);
        }

        // Evictable variant: unlocked seeds are evictable, but contender
        // rows are locked on insert, so exactly the cap can land.
        let seeds: Vec<String> = (0..2)
            .map(|i| format!("conc_{suffix}_evictseed_{i}"))
            .collect();
        for seed in &seeds {
            shared.set_test_now(Some(at(0)));
            assert_eq!(
                shared
                    .record_rate_hit(seed, window, 5, None, 10)
                    .await
                    .expect("seed evictable row"),
                RateHitOutcome::Admitted {
                    newly_inserted: true
                }
            );
        }
        let keys: Vec<String> = (0..16)
            .map(|i| format!("conc_{suffix}_evict_{i}"))
            .collect();
        shared.set_test_now(Some(at(0)));
        let outcomes =
            barrier_first_time_hits(shared.clone(), keys.clone(), window, 0, cooldown, 2).await;
        let inserted = outcomes.iter().filter(|o| outcome_inserted(o)).count();
        assert_eq!(inserted, 2, "exactly cap-many first-time rows may land");
        assert!(physical_window_count(&fixture.store).await <= 2);
        assert_eq!(physical_window_count(&fixture.store).await, 2);
        assert_eq!(
            capacity_counter_count(&fixture.store).await,
            Some(physical_window_count(&fixture.store).await as i64)
        );
        for seed in &seeds {
            shared.reset_rate_key(seed).await.expect("clear evict seed");
        }
        for key in &keys {
            shared
                .reset_rate_key(key)
                .await
                .expect("clear evict contender");
        }
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(0));
        assert_eq!(physical_window_count(&fixture.store).await, 0);

        fixture.teardown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_same_key_concurrent_no_double_evict() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping mongo_same_key_concurrent_no_double_evict: MONGODB_URI not set");
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);
        let window = Duration::from_secs(60);

        let unrelated = format!("samekey_{suffix}_unrelated");
        shared.set_test_now(Some(at(0)));
        assert!(matches!(
            shared
                .record_rate_hit(&unrelated, window, 0, Some(Duration::from_secs(300)), 10)
                .await
                .expect("seed unrelated locked row"),
            RateHitOutcome::Lockout {
                newly_inserted: true,
                ..
            }
        ));

        let same_key = format!("samekey_{suffix}_hot");
        let keys = vec![same_key.clone(); 8];
        shared.set_test_now(Some(at(0)));
        let outcomes = barrier_first_time_hits(shared.clone(), keys, window, 20, None, 2).await;
        let inserted = outcomes.iter().filter(|o| outcome_inserted(o)).count();
        assert_eq!(inserted, 1, "one row may be inserted for the hot key");
        assert!(
            outcomes.iter().all(|o| matches!(
                o,
                RateHitOutcome::Admitted { .. } | RateHitOutcome::CapacityExhausted
            )),
            "unexpected contender outcome: {outcomes:?}"
        );
        assert!(physical_window_count(&fixture.store).await <= 2);
        assert_eq!(physical_window_count(&fixture.store).await, 2);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(2));

        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .remaining_cooldown(&unrelated)
                .await
                .expect("unrelated cooldown"),
            Some(300),
            "the unrelated locked row must survive"
        );

        shared
            .reset_rate_key(&same_key)
            .await
            .expect("reset hot key");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));
        shared
            .reset_rate_key(&unrelated)
            .await
            .expect("reset unrelated");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(0));
        assert_eq!(physical_window_count(&fixture.store).await, 0);

        fixture.teardown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_dual_cap1_and_equal_keys_claim_edges() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping mongo_dual_cap1_and_equal_keys_claim_edges: MONGODB_URI not set");
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let key = |name: &str| format!("dualedge_{suffix}_{name}");
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);
        let window = Duration::from_secs(60);
        let spec = |max_attempts: u32| RateHitSpec {
            window,
            max_attempts,
            cooldown: None,
        };

        // Cap 1, both keys new: neither persists and no claim leaks.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hits_dual(&key("a"), spec(5), &key("b"), spec(5), 1)
                .await
                .expect("dual at cap 1"),
            DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
        );
        assert_eq!(physical_window_count(&fixture.store).await, 0);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(0));

        // Equal keys charge once and claim at most one slot.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hits_dual(&key("eq"), spec(5), &key("eq"), spec(5), 1)
                .await
                .expect("equal-keys dual at cap 1"),
            DualRateHitOutcome::Admitted
        );
        assert_eq!(physical_window_count(&fixture.store).await, 1);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));
        shared.reset_rate_key(&key("eq")).await.expect("clear eq");
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(0));

        // Second-key eval rejection rolls back the first insert and
        // releases its claim: only the seeded second row remains.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("second"), window, 1, None, 10)
                .await
                .expect("seed second key"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        shared.set_test_now(Some(at(1)));
        assert!(matches!(
            shared
                .record_rate_hits_dual(&key("first"), spec(5), &key("second"), spec(1), 10)
                .await
                .expect("dual second rejected"),
            DualRateHitOutcome::SecondRejected(RateHitRejection::Exceeded(_))
        ));
        assert_eq!(physical_window_count(&fixture.store).await, 1);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));
        shared.set_test_now(Some(at(1)));
        assert_eq!(
            shared
                .record_rate_hit(&key("first"), window, 5, None, 10)
                .await
                .expect("first key after rollback"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );

        fixture.teardown().await;
    }

    // T3: admission is serialized through the capacity document, so a
    // concurrent resync (prune) can never erase an in-flight claim and push
    // the physical row count above the cap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_concurrent_admission_and_resync_stays_exact() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!(
                "skipping mongo_concurrent_admission_and_resync_stays_exact: MONGODB_URI not set"
            );
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let window = Duration::from_secs(60);
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);

        let seeds: Vec<String> = (0..4).map(|i| format!("resync_{suffix}_seed{i}")).collect();
        for seed in &seeds {
            shared.set_test_now(Some(at(0)));
            let _ = shared
                .record_rate_hit(seed, window, 5, None, 10)
                .await
                .expect("seed row");
        }

        let cap = 3_usize;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut pruners = Vec::new();
        for _ in 0..2 {
            let shared = shared.clone();
            let stop = stop.clone();
            pruners.push(tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    shared.prune_expired().await.expect("concurrent prune");
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }));
        }

        let keys: Vec<String> = (0..16).map(|i| format!("resync_{suffix}_hit{i}")).collect();
        shared.set_test_now(Some(at(0)));
        let outcomes =
            barrier_first_time_hits(shared.clone(), keys.clone(), window, 5, None, cap).await;

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for pruner in pruners {
            pruner.await.expect("join pruner");
        }

        let physical = physical_window_count(&fixture.store).await;
        assert!(
            physical <= cap as u64,
            "cap overshoot under concurrent resync: {physical} > {cap}"
        );
        assert_eq!(
            capacity_counter_count(&fixture.store).await,
            Some(physical as i64),
            "counter must equal the physical count after the dust settles"
        );
        // Admission count is not bounded here: eviction-on-success can admit a
        // new key by replacing an evicted one many times while the physical
        // count stays at the cap. The cap and counter invariants above are the
        // T3 proof.
        assert!(
            outcomes.iter().all(|o| matches!(
                o,
                RateHitOutcome::Admitted { .. } | RateHitOutcome::CapacityExhausted
            )),
            "first-time contenders only admit or hit capacity: {outcomes:?}"
        );

        for seed in &seeds {
            shared.reset_rate_key(seed).await.expect("clear seed");
        }
        for key in &keys {
            shared.reset_rate_key(key).await.expect("clear hit");
        }
        fixture.teardown().await;
    }

    // T4: the windows collection has no TTL index, and admission itself
    // deletes an expired row and decrements the counter, so a new key is
    // admitted at capacity instead of being falsely rejected.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_expired_window_frees_slot_for_new_key() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping mongo_expired_window_frees_slot_for_new_key: MONGODB_URI not set");
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let key = |name: &str| format!("expired_{suffix}_{name}");
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);

        // No TTL index may exist on rate_limit_windows any more.
        let windows = fixture.store.db().collection::<mongodb::bson::Document>(
            metal_auth::db::mongo::indexes::RATE_LIMIT_WINDOWS_COLLECTION,
        );
        let mut cursor = windows.list_indexes().await.expect("list indexes");
        while cursor.advance().await.expect("advance cursor") {
            let model = cursor.deserialize_current().expect("deserialize index");
            assert!(
                model.options.and_then(|o| o.expire_after).is_none(),
                "rate_limit_windows must not carry a TTL index"
            );
        }

        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("short"), Duration::from_secs(10), 5, None, 10)
                .await
                .expect("seed short window"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));

        // Past expiry, at cap 1: the expired row is deleted and counted down
        // by admission itself, so the new key fits.
        shared.set_test_now(Some(at(11)));
        assert_eq!(
            shared
                .record_rate_hit(&key("new"), Duration::from_secs(60), 5, None, 1)
                .await
                .expect("new key at cap after expiry"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(physical_window_count(&fixture.store).await, 1);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));

        shared.reset_rate_key(&key("new")).await.expect("clear new");
        fixture.teardown().await;
    }

    // T6: a dual that cannot fit must not evict a victim on its way to the
    // rejection. Eviction happens only after both charges admit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mongo_failed_dual_preserves_victim_window() {
        let Some(fixture) = get_mongo_store().await else {
            eprintln!("skipping mongo_failed_dual_preserves_victim_window: MONGODB_URI not set");
            return;
        };
        let shared = fixture.store.shared_state_store();
        let suffix = Uuid::new_v4();
        let key = |name: &str| format!("victim_{suffix}_{name}");
        let window = Duration::from_secs(60);
        let base = Utc::now();
        let at = |secs: i64| base + chrono::Duration::seconds(secs);
        let spec = RateHitSpec {
            window,
            max_attempts: 5,
            cooldown: None,
        };

        // max_attempts 1: a second hit on the victim yields Exceeded only if
        // its recorded attempt survived; an evicted key would insert anew.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hit(&key("v"), window, 1, None, 10)
                .await
                .expect("seed victim"),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));

        // Cap 1, one evictable victim, two new keys: only one slot can ever
        // exist, so the dual must refuse without evicting the victim.
        shared.set_test_now(Some(at(0)));
        assert_eq!(
            shared
                .record_rate_hits_dual(&key("a"), spec, &key("b"), spec, 1)
                .await
                .expect("dual cannot fit"),
            DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
        );
        assert_eq!(physical_window_count(&fixture.store).await, 1);
        assert_eq!(capacity_counter_count(&fixture.store).await, Some(1));

        shared.set_test_now(Some(at(0)));
        assert!(
            matches!(
                shared
                    .record_rate_hit(&key("v"), window, 1, None, 10)
                    .await
                    .expect("victim after failed dual"),
                RateHitOutcome::Exceeded { .. }
            ),
            "the victim must keep its budget after a rejected dual"
        );

        shared
            .reset_rate_key(&key("v"))
            .await
            .expect("clear victim");
        fixture.teardown().await;
    }
}
