use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{Executor, MySql, MySqlPool};

use crate::{
    db::mysql::is_mysql_duplicate_key_error,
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

fn is_deadlock(err: &AppError) -> bool {
    let db = match err {
        AppError::Database(db) | AppError::DatabaseUnavailable(db) => db,
        _ => return false,
    };
    db.source
        .as_deref()
        .and_then(|src| src.downcast_ref::<sqlx::Error>())
        .is_some_and(|sqlx_err| match sqlx_err {
            sqlx::Error::Database(db_err) => db_err
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|mysql_err| matches!(mysql_err.number(), 1213 | 1205)),
            _ => false,
        })
}

const MAX_TX_ATTEMPTS: u32 = 5;

async fn backoff(attempt: u32) {
    tokio::time::sleep(Duration::from_millis(u64::from(attempt + 1) * 10)).await;
}

async fn insert_placeholder<'e, E>(
    executor: E,
    key: &str,
    now: DateTime<Utc>,
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query(
        r#"
        INSERT INTO rate_limit_windows (`key`, attempts, locked_until, expires_at)
        VALUES (?, JSON_ARRAY(), NULL, ?)
        "#,
    )
    .bind(key)
    .bind(now)
    .execute(executor)
    .await;
    match result {
        Ok(result) => Ok(result.rows_affected() > 0),
        Err(err) if is_mysql_duplicate_key_error(&err) => Ok(false),
        Err(err) => Err(AppError::from(err)),
    }
}

async fn select_for_update<'e, E>(
    executor: E,
    key: &str,
) -> Result<Option<(serde_json::Value, Option<DateTime<Utc>>)>, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    sqlx::query_as::<MySql, (serde_json::Value, Option<DateTime<Utc>>)>(
        r#"
        SELECT attempts, locked_until
        FROM rate_limit_windows
        WHERE `key` = ?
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
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query(
        r#"
        DELETE FROM rate_limit_windows
        WHERE expires_at <= ? AND (? IS NULL OR `key` <> ?)
        "#,
    )
    .bind(now)
    .bind(except_key)
    .bind(except_key)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

async fn count_windows<'e, E>(executor: E) -> Result<i64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    sqlx::query_scalar::<MySql, i64>("SELECT CAST(COUNT(*) AS SIGNED) FROM rate_limit_windows")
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
    E: Executor<'e, Database = MySql>,
{
    sqlx::query(
        r#"
        UPDATE rate_limit_windows
        SET attempts = ?, locked_until = ?, expires_at = ?
        WHERE `key` = ?
        "#,
    )
    .bind(attempts)
    .bind(locked_until)
    .bind(expires_at)
    .bind(key)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn delete_window<'e, E>(executor: E, key: &str) -> Result<u64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query("DELETE FROM rate_limit_windows WHERE `key` = ?")
        .bind(key)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

async fn delete_expired_consumed<'e, E>(executor: E, now: DateTime<Utc>) -> Result<u64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query("DELETE FROM consumed_oauth_states WHERE expires_at <= ?")
        .bind(now)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(result.rows_affected())
}

pub async fn record_rate_hit(
    pool: &MySqlPool,
    key: &str,
    now: DateTime<Utc>,
    window: Duration,
    max_attempts: u32,
    cooldown: Option<Duration>,
    max_entries: usize,
) -> Result<RateHitOutcome, AppError> {
    // InnoDB gap/insert-intention locks can deadlock concurrent same-key
    // transactions; retrying the whole transaction is the standard remedy.
    for attempt in 0..MAX_TX_ATTEMPTS {
        match record_rate_hit_once(pool, key, now, window, max_attempts, cooldown, max_entries)
            .await
        {
            Err(err) if attempt + 1 < MAX_TX_ATTEMPTS && is_deadlock(&err) => {
                backoff(attempt).await
            }
            result => return result,
        }
    }
    unreachable!("retry loop always returns")
}

async fn record_rate_hit_once(
    pool: &MySqlPool,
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
        delete_expired_consumed(&mut *tx, now).await?;
        let count = count_windows(&mut *tx).await?;
        // Count includes the placeholder row just inserted for `key`.
        if i128::from(count) > i128::try_from(max_entries).unwrap_or(i128::MAX) {
            tx.rollback().await.map_err(AppError::from)?;
            return Ok(RateHitOutcome::CapacityExhausted);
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
    pool: &MySqlPool,
    key: &str,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<(), AppError> {
    for attempt in 0..MAX_TX_ATTEMPTS {
        match pop_rate_attempt_once(pool, key, now, window).await {
            Err(err) if attempt + 1 < MAX_TX_ATTEMPTS && is_deadlock(&err) => {
                backoff(attempt).await
            }
            result => return result,
        }
    }
    unreachable!("retry loop always returns")
}

async fn pop_rate_attempt_once(
    pool: &MySqlPool,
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

pub async fn reset_rate_key(pool: &MySqlPool, key: &str) -> Result<(), AppError> {
    for attempt in 0..MAX_TX_ATTEMPTS {
        match delete_window(pool, key).await {
            Err(err) if attempt + 1 < MAX_TX_ATTEMPTS && is_deadlock(&err) => {
                backoff(attempt).await
            }
            result => {
                result?;
                return Ok(());
            }
        }
    }
    unreachable!("retry loop always returns")
}

pub async fn remaining_cooldown(
    pool: &MySqlPool,
    key: &str,
    now: DateTime<Utc>,
) -> Result<Option<u64>, AppError> {
    let locked_until: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT locked_until FROM rate_limit_windows WHERE `key` = ?")
            .bind(key)
            .fetch_optional(pool)
            .await
            .map_err(AppError::from)?;
    Ok(match locked_until {
        Some(Some(dt)) => remaining_cooldown_secs(Some(dt.timestamp_micros()), now_micros(now)),
        _ => None,
    })
}

pub async fn prune_expired(pool: &MySqlPool, now: DateTime<Utc>) -> Result<u64, AppError> {
    for attempt in 0..MAX_TX_ATTEMPTS {
        match prune_expired_once(pool, now).await {
            Err(err) if attempt + 1 < MAX_TX_ATTEMPTS && is_deadlock(&err) => {
                backoff(attempt).await
            }
            result => return result,
        }
    }
    unreachable!("retry loop always returns")
}

async fn prune_expired_once(pool: &MySqlPool, now: DateTime<Utc>) -> Result<u64, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from)?;
    let windows = delete_expired_windows(&mut *tx, now, None).await?;
    let consumed = delete_expired_consumed(&mut *tx, now).await?;
    tx.commit().await.map_err(AppError::from)?;
    Ok(windows + consumed)
}

pub async fn claim_oauth_state(
    pool: &MySqlPool,
    token_hash: [u8; 32],
    expires_at: DateTime<Utc>,
) -> Result<bool, AppError> {
    for attempt in 0..MAX_TX_ATTEMPTS {
        match claim_oauth_state_once(pool, token_hash, expires_at).await {
            Err(err) if attempt + 1 < MAX_TX_ATTEMPTS && is_deadlock(&err) => {
                backoff(attempt).await
            }
            result => return result,
        }
    }
    unreachable!("retry loop always returns")
}

async fn claim_oauth_state_once(
    pool: &MySqlPool,
    token_hash: [u8; 32],
    expires_at: DateTime<Utc>,
) -> Result<bool, AppError> {
    let now = Utc::now();
    // Retry once if a concurrent prune deletes the expired row after the
    // duplicate-key error but before the locked re-read.
    for _ in 0..2 {
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let result = sqlx::query(
            r#"
            INSERT INTO consumed_oauth_states (token_hash, expires_at)
            VALUES (?, ?)
            "#,
        )
        .bind(token_hash.as_slice())
        .bind(expires_at)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(_) => {
                tx.commit().await.map_err(AppError::from)?;
                return Ok(true);
            }
            Err(err) if is_mysql_duplicate_key_error(&err) => {
                let existing: Option<DateTime<Utc>> = sqlx::query_scalar(
                    r#"
                    SELECT expires_at FROM consumed_oauth_states
                    WHERE token_hash = ?
                    FOR UPDATE
                    "#,
                )
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(AppError::from)?;
                match existing {
                    None => {
                        tx.rollback().await.map_err(AppError::from)?;
                    }
                    Some(existing_expires) if existing_expires <= now => {
                        sqlx::query(
                            r#"
                            UPDATE consumed_oauth_states
                            SET expires_at = ?
                            WHERE token_hash = ?
                            "#,
                        )
                        .bind(expires_at)
                        .bind(token_hash.as_slice())
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from)?;
                        tx.commit().await.map_err(AppError::from)?;
                        return Ok(true);
                    }
                    Some(_) => {
                        tx.rollback().await.map_err(AppError::from)?;
                        return Ok(false);
                    }
                }
            }
            Err(err) => return Err(AppError::from(err)),
        }
    }
    Err(stored_state_error())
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
