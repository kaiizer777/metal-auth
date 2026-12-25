use chrono::{DateTime, Utc};
use sqlx::{Executor, Postgres};
use uuid::Uuid;

use crate::{
    db::models::{PasswordResetToken, User, VerificationToken},
    error::AppError,
};

pub async fn create_user<'e, E>(
    executor: E,
    email: &str,
    password_hash: &str,
) -> Result<User, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let normalized = crate::auth::service::normalize_email(email);
    let row = sqlx::query_as::<Postgres, User>(
        r#"
        INSERT INTO users (email, password_hash)
        VALUES ($1, $2)
        RETURNING id, email, password_hash, email_verified, created_at, updated_at
        "#,
    )
    .bind(normalized)
    .bind(password_hash)
    .fetch_one(executor)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.code().as_deref() == Some("23505") => {
            AppError::EmailAlreadyExists
        }
        other => AppError::from(other),
    })?;

    Ok(row)
}

pub async fn get_user_by_id<'e, E>(executor: E, id: Uuid) -> Result<Option<User>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, User>(
        r#"
        SELECT id, email, password_hash, email_verified, created_at, updated_at
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn get_user_by_email<'e, E>(executor: E, email: &str) -> Result<Option<User>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let normalized = crate::auth::service::normalize_email(email);
    sqlx::query_as::<Postgres, User>(
        r#"
        SELECT id, email, password_hash, email_verified, created_at, updated_at
        FROM users
        WHERE LOWER(email) = LOWER($1)
        "#,
    )
    .bind(normalized)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn set_email_verified<'e, E>(
    executor: E,
    user_id: Uuid,
    verified: bool,
) -> Result<(), AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        r#"
        UPDATE users
        SET email_verified = $1, updated_at = NOW()
        WHERE id = $2
        "#,
    )
    .bind(verified)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(())
}

pub async fn update_password_hash<'e, E>(
    executor: E,
    user_id: Uuid,
    new_hash: &str,
) -> Result<(), AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        r#"
        UPDATE users
        SET password_hash = $1, updated_at = NOW()
        WHERE id = $2
        "#,
    )
    .bind(new_hash)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(())
}

pub async fn create_verification_token<'e, E>(
    executor: E,
    user_id: Uuid,
    token_hash: &[u8],
    expires_at: DateTime<Utc>,
) -> Result<VerificationToken, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, VerificationToken>(
        r#"
        INSERT INTO verification_tokens (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        RETURNING token_hash, user_id, expires_at, created_at
        "#,
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn consume_verification_token<'e, E>(
    executor: E,
    token_hash: &[u8],
) -> Result<Option<VerificationToken>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, VerificationToken>(
        r#"
        DELETE FROM verification_tokens
        WHERE token_hash = $1
        RETURNING token_hash, user_id, expires_at, created_at
        "#,
    )
    .bind(token_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn create_password_reset_token<'e, E>(
    executor: E,
    user_id: Uuid,
    token_hash: &[u8],
    expires_at: DateTime<Utc>,
) -> Result<PasswordResetToken, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, PasswordResetToken>(
        r#"
        INSERT INTO password_reset_tokens (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        RETURNING token_hash, user_id, expires_at, created_at
        "#,
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn consume_password_reset_token<'e, E>(
    executor: E,
    token_hash: &[u8],
) -> Result<Option<PasswordResetToken>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, PasswordResetToken>(
        r#"
        DELETE FROM password_reset_tokens
        WHERE token_hash = $1
        RETURNING token_hash, user_id, expires_at, created_at
        "#,
    )
    .bind(token_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn delete_user_password_reset_tokens<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn delete_user<'e, E>(executor: E, user_id: Uuid) -> Result<bool, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected() > 0)
}

pub async fn delete_verification_tokens_for_user<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM verification_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn get_password_hash_locked<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<Option<String>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .fetch_optional(executor)
        .await
        .map_err(AppError::from)
}

pub async fn get_email_verified_locked<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<Option<bool>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .fetch_optional(executor)
        .await
        .map_err(AppError::from)
}

pub async fn delete_expired_verification_tokens<'e, E>(executor: E) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM verification_tokens WHERE expires_at <= NOW()")
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn delete_expired_password_reset_tokens<'e, E>(executor: E) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM password_reset_tokens WHERE expires_at <= NOW()")
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use sqlx::PgPool;
    use uuid::Uuid;

    use super::delete_expired_password_reset_tokens;

    #[test]
    fn email_normalization_maps_canonical_forms_to_same_bytes() {
        let precomposed = crate::auth::service::normalize_email("CAF\u{c9}@Example.COM");
        let decomposed = crate::auth::service::normalize_email("CAFE\u{301}@EXAMPLE.COM");
        assert_eq!(precomposed, decomposed);
        assert_eq!(precomposed, "caf\u{e9}@example.com");
    }

    async fn test_pool() -> Option<PgPool> {
        dotenvy::dotenv().ok();
        let url = match std::env::var("DATABASE_URL") {
            Ok(u) => u,
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "DATABASE_URL must be set in CI"
                );
                return None;
            }
        };
        Some(
            crate::db::init_pool(&crate::Config {
                database_url: url,
                ..Default::default()
            })
            .await
            .expect("failed to initialize test database pool"),
        )
    }

    #[tokio::test]
    async fn delete_expired_password_reset_tokens_deletes_only_expired() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let user_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash) VALUES ($1, 'hash') RETURNING id",
        )
        .bind(format!("reset_reap_{}@example.com", Uuid::new_v4()))
        .fetch_one(&pool)
        .await
        .expect("insert user");
        let expired_hash = [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
        let live_hash = [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
        let now = Utc::now();
        for (hash, expires_at) in [
            (&expired_hash, now - chrono::Duration::hours(1)),
            (&live_hash, now + chrono::Duration::hours(1)),
        ] {
            sqlx::query(
                "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(hash.as_slice())
            .bind(user_id)
            .bind(expires_at)
            .execute(&pool)
            .await
            .expect("insert reset token");
        }

        let deleted = delete_expired_password_reset_tokens(&pool)
            .await
            .expect("delete expired reset tokens");
        assert!(deleted >= 1);

        let expired_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash = $1")
                .bind(expired_hash.as_slice())
                .fetch_one(&pool)
                .await
                .expect("count expired");
        assert_eq!(expired_left, 0);
        let live_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash = $1")
                .bind(live_hash.as_slice())
                .fetch_one(&pool)
                .await
                .expect("count live");
        assert_eq!(live_left, 1);

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }
}
