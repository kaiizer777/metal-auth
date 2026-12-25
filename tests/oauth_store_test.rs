mod common;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use metal_auth::{AppError, DatabaseStore};
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
use uuid::Uuid;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
async fn assert_oauth_store_crud_and_cascade(store: &dyn DatabaseStore) {
    let email_one = common::dynamic_email();
    let email_two = common::dynamic_email();
    let user_one = store
        .users()
        .create_user(&email_one, "$argon2id$v=19$m=16,t=2,p=1$placeholder$hash")
        .await
        .expect("create first user");
    let user_two = store
        .users()
        .create_user(&email_two, "$argon2id$v=19$m=16,t=2,p=1$placeholder$hash")
        .await
        .expect("create second user");

    let provider_id = "microsoft";
    let provider_user_id = format!("oid-{}", Uuid::new_v4());

    let linked = store
        .oauth()
        .link_account(user_one.id, provider_id, &provider_user_id, &email_one)
        .await
        .expect("link oauth account");
    assert_eq!(linked.user_id, user_one.id);
    assert_eq!(linked.provider_id, provider_id);
    assert_eq!(linked.provider_user_id, provider_user_id);
    assert_eq!(linked.email, email_one.to_lowercase());

    let fetched = store
        .oauth()
        .get_account(provider_id, &provider_user_id)
        .await
        .expect("get linked account")
        .expect("linked account present");
    assert_eq!(fetched.id, linked.id);
    assert_eq!(fetched.user_id, user_one.id);

    let listed = store
        .oauth()
        .list_accounts_for_user(user_one.id)
        .await
        .expect("list linked accounts");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, linked.id);

    let conflict = store
        .oauth()
        .link_account(user_two.id, provider_id, &provider_user_id, &email_two)
        .await
        .expect_err("duplicate provider identity must fail");
    assert!(
        matches!(conflict, AppError::OAuthAccountLinkConflict),
        "expected OAuthAccountLinkConflict, got {conflict:?}"
    );

    let other_provider_user_id = format!("oid-{}", Uuid::new_v4());
    let same_user_conflict = store
        .oauth()
        .link_account(
            user_one.id,
            provider_id,
            &other_provider_user_id,
            &email_one,
        )
        .await
        .expect_err("different provider account for same user must fail");
    assert!(
        matches!(same_user_conflict, AppError::OAuthAccountLinkConflict),
        "expected OAuthAccountLinkConflict, got {same_user_conflict:?}"
    );
    let listed_after_conflict = store
        .oauth()
        .list_accounts_for_user(user_one.id)
        .await
        .expect("list linked accounts after conflict");
    assert_eq!(listed_after_conflict.len(), 1);
    assert_eq!(listed_after_conflict[0].id, linked.id);

    // A different provider for the same user stays legal.
    let other_provider = format!("other-{}", Uuid::new_v4());
    store
        .oauth()
        .link_account(user_one.id, "github", &other_provider, &email_one)
        .await
        .expect("different provider for same user must succeed");
    assert!(
        store
            .oauth()
            .unlink_account(user_one.id, "github")
            .await
            .expect("unlink other provider")
    );

    let unlinked = store
        .oauth()
        .unlink_account(user_one.id, provider_id)
        .await
        .expect("unlink account");
    assert!(unlinked);

    let unlinked_again = store
        .oauth()
        .unlink_account(user_one.id, provider_id)
        .await
        .expect("idempotent unlink");
    assert!(!unlinked_again);

    assert!(
        store
            .oauth()
            .get_account(provider_id, &provider_user_id)
            .await
            .expect("get after unlink")
            .is_none()
    );

    store
        .oauth()
        .link_account(user_one.id, provider_id, &provider_user_id, &email_one)
        .await
        .expect("re-link before user deletion");

    // Standalone Mongo without the explicit opt-in rejects the cascade; the
    // guard must leave the user and its linked account intact.
    match store.users().delete_user(user_one.id).await {
        Ok(deleted) => {
            assert!(deleted);

            assert!(
                store
                    .oauth()
                    .get_account(provider_id, &provider_user_id)
                    .await
                    .expect("get after cascade delete")
                    .is_none()
            );
            assert!(
                store
                    .oauth()
                    .list_accounts_for_user(user_one.id)
                    .await
                    .expect("list after cascade delete")
                    .is_empty()
            );
        }
        Err(AppError::TransactionNotSupported) => {
            assert!(
                store
                    .users()
                    .get_user_by_id(user_one.id)
                    .await
                    .expect("fetch user after rejected delete")
                    .is_some(),
                "the guard must leave the user intact"
            );
            assert!(
                store
                    .oauth()
                    .get_account(provider_id, &provider_user_id)
                    .await
                    .expect("get account after rejected delete")
                    .is_some(),
                "the guard must not partially cascade the linked account"
            );
        }
        Err(e) => panic!("unexpected delete error: {e:?}"),
    }

    let _ = store.users().delete_user(user_two.id).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_postgres() {
    let Some(app) = common::setup_test_app().await else {
        return;
    };
    assert_oauth_store_crud_and_cascade(app.state.store.as_ref()).await;
}

#[cfg(all(feature = "postgres", feature = "axum"))]
#[tokio::test]
async fn test_postgres_link_account_normalizes_nfc_email() {
    let Some(app) = common::setup_test_app().await else {
        return;
    };
    let store = app.state.store.as_ref();
    let user_email = common::dynamic_email();
    let user = store
        .users()
        .create_user(&user_email, "$argon2id$v=19$m=16,t=2,p=1$placeholder$hash")
        .await
        .expect("create user");

    let provider_id = "github";
    let provider_user_id = format!("nfc-{}", Uuid::new_v4());
    // NFD "E" + combining acute accent, mixed case, surrounding whitespace.
    let suffix = Uuid::new_v4();
    let nfd_email = format!("  UsE\u{0301}r-{suffix}@Example.COM  ");
    let expected = format!("us\u{00e9}r-{suffix}@example.com");

    let linked = store
        .oauth()
        .link_account(user.id, provider_id, &provider_user_id, &nfd_email)
        .await
        .expect("link account with NFD email");
    assert_eq!(linked.email, expected);

    let fetched = store
        .oauth()
        .get_account(provider_id, &provider_user_id)
        .await
        .expect("get linked account")
        .expect("linked account present");
    assert_eq!(fetched.email, expected);

    let _ = store.users().delete_user(user.id).await;
}

#[cfg(all(feature = "mysql", feature = "axum"))]
#[tokio::test]
async fn test_mysql() {
    let app = common::setup_mysql_test_app().await;
    assert_oauth_store_crud_and_cascade(app.state.store.as_ref()).await;
}

#[cfg(all(feature = "mongodb", feature = "axum"))]
#[tokio::test]
async fn test_mongo() {
    let app = common::setup_mongo_test_app().await;
    assert_oauth_store_crud_and_cascade(app.state.store.as_ref()).await;
    app.teardown_mongo().await;
}
