use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{Executor, PgPool, Postgres};

use crate::{
    db::store::{
        RateHitKind, RateHitOutcome, evaluate_rate_window, rate_row_expires_at,
        remaining_cooldown_secs,
    },
    error::{AppError, DbError},
};

fn stored_state_error() -> AppError {
    AppError::Database(DbError::new("invalid stored shared state"))
}

fn now_micros(now: DateTime<Utc>) -> i64 {
    now.timestamp_micros()
}

fn micros_to_datetime(micros: i64) -> Result<DateTime<Utc>, AppError> {
    DateTime::from_timestamp_micros(micros).ok_or_else(stored_state_error)
}

fn encode_attempts(attempts: &[i64]) -> serde_json::Value {
    serde_json::json!(attempts)
}

fn decode_attempts(value: serde_json::Value) -> Result<Vec<i64>, AppError> {
    let items = value.as_array().ok_or_else(stored_state_error)?;
    let mut attempts = Vec::with_capacity(items.len());
    for item in items {
        let micros = item
            .as_i64()
            .or_else(|| item.as_u64().and_then(|v| i64::try_from(v).ok()))
            .ok_or_else(stored_state_error)?;
        attempts.push(micros);
    }
    Ok(attempts)
}

async fn insert_placeholder<'e, E>(
    executor: E,
    key: &str,
    now: DateTime<Utc>,
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let inserted: Option<String> = sqlx::query_scalar(
        r#"
        INSERT INTO rate_limit_windows (key, attempts, locked_until, expires_at)
        VALUES ($1, '[]'::jsonb, NULL, $2)
        ON CONFLICT (key) DO NOTHING
        RETURNING key
        "#,
    )
    .bind(key)
    .bind(now)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)?;
    Ok(inserted.is_some())
}

async fn select_for_update<'e, E>(
    executor: E,
    key: &str,
) -> Result<Option<(serde_json::Value, Option<DateTime<Utc>>)>, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<Postgres, (serde_json::Value, Option<DateTime<Utc>>)>(
        r#"
        SELECT attempts, locked_until
        FROM rate_limit_windows
        WHERE key = $1
        FOR UPDATE
        "#,
    )
    .bind(key)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

async fn delete_expired_windows<'e, E>(
    executor: E,
    now: DateTime<Utc>,
    except_key: Option<&str>,
) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query(
        r#"
        DELETE FROM rate_limit_windows
        WHERE expires_at <= $1 AND ($2::text IS NULL OR key <> $2)
        "#,
    )
    .bind(now)
    .bind(except_key)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

async fn count_windows<'e, E>(executor: E) -> Result<i64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_scalar::<Postgres, i64>("SELECT COUNT(*) FROM rate_limit_windows")
        .fetch_one(executor)
        .await
        .map_err(AppError::from)
}

async fn update_window<'e, E>(
    executor: E,
    key: &str,
    attempts: serde_json::Value,
    locked_until: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
) -> Result<(), AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        r#"
        UPDATE rate_limit_windows
        SET attempts = $2, locked_until = $3, expires_at = $4
        WHERE key = $1
        "#,
    )
    .bind(key)
    .bind(attempts)
    .bind(locked_until)
    .bind(expires_at)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn delete_window<'e, E>(executor: E, key: &str) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM rate_limit_windows WHERE key = $1")
        .bind(key)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

async fn delete_expired_consumed<'e, E>(executor: E, now: DateTime<Utc>) -> Result<u64, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let result = sqlx::query("DELETE FROM consumed_oauth_states WHERE expires_at <= $1")
        .bind(now)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

pub async fn record_rate_hit(
    pool: &PgPool,
    key: &str,
    now: DateTime<Utc>,
    window: Duration,
    max_attempts: u32,
    cooldown: Option<Duration>,
    max_entries: usize,
) -> Result<RateHitOutcome, AppError> {
    let now_us = now_micros(now);
    let mut tx = pool.begin().await.map_err(AppError::from)?;

    let newly_inserted = insert_placeholder(&mut *tx, key, now).await?;
    let (attempts_json, locked_until_dt) = select_for_update(&mut *tx, key)
        .await?
        .ok_or_else(stored_state_error)?;

    if newly_inserted {
        delete_expired_windows(&mut *tx, now, Some(key)).await?;
        // Count includes the placeholder row just inserted for `key`.
        // Evict soonest-expiring unlocked rows (never `key`, never locked)
        // while over cap; exhausted only if still over cap after that.
        loop {
            let count = count_windows(&mut *tx).await?;
            let cap = i128::try_from(max_entries).unwrap_or(i128::MAX);
            if i128::from(count) <= cap {
                break;
            }
            let deleted: u64 = sqlx::query(
                r#"
                DELETE FROM rate_limit_windows
                WHERE key = (
                    SELECT key FROM rate_limit_windows
                    WHERE locked_until IS NULL AND key <> $1
                    ORDER BY expires_at ASC, key ASC
                    LIMIT 1
                ) AND locked_until IS NULL
                "#,
            )
            .bind(key)
            .execute(&mut *tx)
            .await
            .map_err(AppError::from)?
            .rows_affected();
            if deleted == 0 {
                tx.rollback().await.map_err(AppError::from)?;
                return Ok(RateHitOutcome::CapacityExhausted);
            }
        }
    }

    let stored_attempts = decode_attempts(attempts_json)?;
    let stored_locked_until = locked_until_dt.map(|dt| dt.timestamp_micros());
    let eval = evaluate_rate_window(
        &stored_attempts,
        stored_locked_until,
        now_us,
        window,
        max_attempts,
        cooldown,
    );

    let locked_until = eval.locked_until.map(micros_to_datetime).transpose()?;
    let expires_at = micros_to_datetime(eval.expires_at)?;
    update_window(
        &mut *tx,
        key,
        encode_attempts(&eval.attempts),
        locked_until,
        expires_at,
    )
    .await?;

    tx.commit().await.map_err(AppError::from)?;

    Ok(match eval.kind {
        RateHitKind::Admitted => RateHitOutcome::Admitted { newly_inserted },
        RateHitKind::Exceeded(secs) => RateHitOutcome::Exceeded {
            retry_after_secs: secs,
            newly_inserted,
        },
        RateHitKind::Lockout(secs) => RateHitOutcome::Lockout {
            retry_after_secs: secs,
            newly_inserted,
        },
    })
}

pub async fn pop_rate_attempt(
    pool: &PgPool,
    key: &str,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from)?;
    let Some((attempts_json, locked_until_dt)) = select_for_update(&mut *tx, key).await? else {
        tx.rollback().await.map_err(AppError::from)?;
        return Ok(());
    };

    let mut attempts = decode_attempts(attempts_json)?;
    attempts.pop();
    let locked_until = locked_until_dt.map(|dt| dt.timestamp_micros());
    let expires_at = micros_to_datetime(rate_row_expires_at(
        &attempts,
        locked_until,
        now_micros(now),
        window,
    ))?;
    update_window(
        &mut *tx,
        key,
        encode_attempts(&attempts),
        locked_until_dt,
        expires_at,
    )
    .await?;
    tx.commit().await.map_err(AppError::from)?;
    Ok(())
}

pub async fn reset_rate_key(pool: &PgPool, key: &str) -> Result<(), AppError> {
    delete_window(pool, key).await?;
    Ok(())
}

pub async fn remaining_cooldown(
    pool: &PgPool,
    key: &str,
    now: DateTime<Utc>,
) -> Result<Option<u64>, AppError> {
    let locked_until: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT locked_until FROM rate_limit_windows WHERE key = $1")
            .bind(key)
            .fetch_optional(pool)
            .await
            .map_err(AppError::from)?;
    Ok(match locked_until {
        Some(Some(dt)) => remaining_cooldown_secs(Some(dt.timestamp_micros()), now_micros(now)),
        _ => None,
    })
}

pub async fn prune_expired(pool: &PgPool, now: DateTime<Utc>) -> Result<u64, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from)?;
    let windows = delete_expired_windows(&mut *tx, now, None).await?;
    let consumed = delete_expired_consumed(&mut *tx, now).await?;
    tx.commit().await.map_err(AppError::from)?;
    Ok(windows + consumed)
}

pub async fn claim_oauth_state(
    pool: &PgPool,
    token_hash: [u8; 32],
    expires_at: DateTime<Utc>,
) -> Result<bool, AppError> {
    let claimed: Option<Vec<u8>> = sqlx::query_scalar(
        r#"
        INSERT INTO consumed_oauth_states (token_hash, expires_at)
        SELECT $1, $2 WHERE $2 > NOW()
        ON CONFLICT (token_hash) DO UPDATE
        SET expires_at = EXCLUDED.expires_at
        WHERE consumed_oauth_states.expires_at <= NOW()
          AND EXCLUDED.expires_at > NOW()
        RETURNING token_hash
        "#,
    )
    .bind(token_hash.as_slice())
    .bind(expires_at)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;
    Ok(claimed.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_round_trip_as_json_integers() {
        let attempts = vec![1_000_000, 2_500_000, -5];
        let encoded = encode_attempts(&attempts);
        assert_eq!(encoded, serde_json::json!([1_000_000, 2_500_000, -5]));
        assert_eq!(decode_attempts(encoded).unwrap(), attempts);
    }

    #[test]
    fn attempts_decode_rejects_non_integer_shapes() {
        for value in [
            serde_json::json!({"attempts": []}),
            serde_json::json!(["1"]),
            serde_json::json!([1.5]),
            serde_json::json!(null),
        ] {
            let err = decode_attempts(value).unwrap_err();
            assert!(matches!(err, AppError::Database(_)), "{err:?}");
        }
    }

    #[test]
    fn micros_round_trip() {
        let dt = DateTime::from_timestamp_micros(1_700_000_000_123_456).unwrap();
        assert_eq!(micros_to_datetime(1_700_000_000_123_456).unwrap(), dt);
        assert_eq!(now_micros(dt), 1_700_000_000_123_456);
    }
}
