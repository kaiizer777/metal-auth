use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::{Executor, MySql, MySqlConnection};
use uuid::Uuid;

use crate::{
    db::models::{TotpSecret, TwoFactorToken},
    error::AppError,
};

pub async fn get_secret<'e, E>(executor: E, user_id: Uuid) -> Result<Option<TotpSecret>, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    sqlx::query_as::<MySql, TotpSecret>(
        r#"
        SELECT id, user_id, encrypted_secret, backup_codes, enabled, created_at, updated_at
        FROM totp_secrets
        WHERE user_id = ?
        "#,
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn upsert_secret(
    conn: &mut MySqlConnection,
    user_id: Uuid,
    encrypted_secret: &[u8],
    backup_codes: serde_json::Value,
) -> Result<TotpSecret, AppError> {
    // 1. Non-locking probe: a locking read on an absent row gap-locks the
    // unique index, and concurrent first enrollments then deadlock against
    // the user lock. A present row must still be locked before the user row,
    // because password login locks the factor and then the user; locking the
    // user first here would invert that order and deadlock the other way.
    let factor_present: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM totp_secrets WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(AppError::from)?;

    let locked = if factor_present.is_some() {
        sqlx::query_as::<MySql, TotpSecret>(
            r#"
            SELECT id, user_id, encrypted_secret, backup_codes, enabled, created_at, updated_at
            FROM totp_secrets
            WHERE user_id = ?
            FOR UPDATE
            "#,
        )
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(AppError::from)?
    } else {
        None
    };

    if locked.as_ref().is_some_and(|secret| secret.enabled) {
        return Err(AppError::TotpAlreadyEnabled);
    }

    // 2. Lock parent user row: absent-row enrollments hold no totp_secrets
    // locks yet, so they serialize here and step 3 inserts race-free.
    let user_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = ? FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(AppError::from)?;

    if user_exists.is_none() {
        return Err(AppError::NotFound);
    }

    // 3. A row locked in step 1 is already final: its lock excludes every
    // writer until commit. Only the absent-row path can miss a row inserted
    // between steps 1 and 2, so only it re-reads under the user lock.
    let existing = match locked {
        Some(secret) => Some(secret),
        None => sqlx::query_as::<MySql, TotpSecret>(
            r#"
            SELECT id, user_id, encrypted_secret, backup_codes, enabled, created_at, updated_at
            FROM totp_secrets
            WHERE user_id = ?
            FOR UPDATE
            "#,
        )
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(AppError::from)?,
    };

    let now = Utc::now();
    match existing {
        Some(secret) => {
            if secret.enabled {
                return Err(AppError::TotpAlreadyEnabled);
            }
            sqlx::query(
                r#"
                UPDATE totp_secrets
                SET encrypted_secret = ?, backup_codes = ?, updated_at = ?
                WHERE user_id = ?
                "#,
            )
            .bind(encrypted_secret)
            .bind(&backup_codes)
            .bind(now)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(AppError::from)?;

            Ok(TotpSecret {
                id: secret.id,
                user_id,
                encrypted_secret: encrypted_secret.to_vec(),
                backup_codes,
                enabled: false,
                created_at: secret.created_at,
                updated_at: now,
            })
        }
        None => {
            let id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO totp_secrets (id, user_id, encrypted_secret, backup_codes, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, FALSE, ?, ?)
                "#,
            )
            .bind(id)
            .bind(user_id)
            .bind(encrypted_secret)
            .bind(&backup_codes)
            .bind(now)
            .bind(now)
            .execute(&mut *conn)
            .await
            .map_err(AppError::from)?;

            Ok(TotpSecret {
                id,
                user_id,
                encrypted_secret: encrypted_secret.to_vec(),
                backup_codes,
                enabled: false,
                created_at: now,
                updated_at: now,
            })
        }
    }
}

pub async fn enable_totp<'e, E>(executor: E, user_id: Uuid) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query(
        r#"
        UPDATE totp_secrets
        SET enabled = TRUE, updated_at = UTC_TIMESTAMP(6)
        WHERE user_id = ? AND enabled = FALSE
        "#,
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(result.rows_affected() > 0)
}

pub async fn disable_totp<'e, E>(executor: E, user_id: Uuid) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query(
        r#"
        UPDATE totp_secrets
        SET enabled = FALSE, updated_at = UTC_TIMESTAMP(6)
        WHERE user_id = ? AND enabled = TRUE
        "#,
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(result.rows_affected() > 0)
}

pub async fn record_used_code<'e, E>(
    executor: E,
    user_id: Uuid,
    code_hash: &[u8],
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let id = Uuid::new_v4();
    let now = Utc::now();
    let result = sqlx::query(
        r#"
        INSERT INTO totp_used_codes (id, user_id, code_hash, used_at)
        VALUES (?, ?, ?, ?)
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(code_hash)
    .bind(now)
    .execute(executor)
    .await;

    match result {
        Ok(r) => Ok(r.rows_affected() > 0),
        Err(ref e) if crate::db::mysql::is_mysql_duplicate_key_error(e) => {
            Err(AppError::TotpCodeReplayed)
        }
        Err(e) => Err(AppError::from(e)),
    }
}

pub async fn is_code_used<'e, E>(
    executor: E,
    user_id: Uuid,
    code_hash: &[u8],
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let exists: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM totp_used_codes
            WHERE user_id = ? AND code_hash = ?
        )
        "#,
    )
    .bind(user_id)
    .bind(code_hash)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)?;

    Ok(exists)
}

pub async fn create_two_factor_token<'e, E>(
    executor: E,
    user_id: Uuid,
    token_hash: &[u8],
    credential_hash: &str,
    expires_at: DateTime<Utc>,
) -> Result<TwoFactorToken, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO two_factor_tokens (id, user_id, token_hash, credential_hash, expires_at)
        VALUES (?, ?, ?, ?, ?)
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(credential_hash)
    .bind(expires_at)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(TwoFactorToken {
        id,
        user_id,
        token_hash: token_hash.to_vec(),
        credential_hash: Some(credential_hash.to_string()),
        expires_at,
    })
}

pub async fn consume_two_factor_token(
    conn: &mut MySqlConnection,
    token_hash: &[u8],
) -> Result<Option<TwoFactorToken>, AppError> {
    let row = sqlx::query_as::<MySql, TwoFactorToken>(
        r#"
        SELECT id, user_id, token_hash, credential_hash, expires_at
        FROM two_factor_tokens
        WHERE token_hash = ?
        FOR UPDATE
        "#,
    )
    .bind(token_hash)
    .fetch_optional(&mut *conn)
    .await
    .map_err(AppError::from)?;

    if row.is_some() {
        sqlx::query("DELETE FROM two_factor_tokens WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&mut *conn)
            .await
            .map_err(AppError::from)?;
    }

    Ok(row)
}

pub async fn delete_two_factor_tokens_for_user<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<u64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query("DELETE FROM two_factor_tokens WHERE user_id = ?")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn prune_expired_two_factor_tokens<'e, E>(executor: E) -> Result<u64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query("DELETE FROM two_factor_tokens WHERE expires_at <= UTC_TIMESTAMP(6)")
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn prune_used_codes<'e, E>(executor: E, max_age: Duration) -> Result<u64, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let cutoff =
        Utc::now() - ChronoDuration::from_std(max_age).unwrap_or(ChronoDuration::minutes(10));
    let result = sqlx::query("DELETE FROM totp_used_codes WHERE used_at <= ?")
        .bind(cutoff)
        .execute(executor)
        .await
        .map_err(AppError::from)?;

    Ok(result.rows_affected())
}

pub async fn is_totp_enabled_locked<'e, E>(executor: E, user_id: Uuid) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    sqlx::query_scalar::<_, bool>("SELECT enabled FROM totp_secrets WHERE user_id = ? FOR SHARE")
        .bind(user_id)
        .fetch_optional(executor)
        .await
        .map(|enabled| enabled.unwrap_or_default())
        .map_err(AppError::from)
}

pub async fn activate_pending_secret<'e, E>(
    executor: E,
    user_id: Uuid,
    encrypted_secret: &[u8],
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let result = sqlx::query(
        r#"
        UPDATE totp_secrets
        SET enabled = TRUE, updated_at = UTC_TIMESTAMP(6)
        WHERE user_id = ? AND encrypted_secret = ? AND enabled = FALSE
        "#,
    )
    .bind(user_id)
    .bind(encrypted_secret)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(result.rows_affected() > 0)
}

fn escape_json_search_pattern(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

pub async fn consume_backup_code<'e, E>(
    executor: E,
    user_id: Uuid,
    matched_hash: &str,
) -> Result<bool, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    let escaped_hash = escape_json_search_pattern(matched_hash);
    let result = sqlx::query(
        r#"
        UPDATE totp_secrets
        SET backup_codes = JSON_REMOVE(
                backup_codes,
                JSON_UNQUOTE(JSON_SEARCH(backup_codes, 'one', ?, '\\'))
            ),
            updated_at = UTC_TIMESTAMP(6)
        WHERE user_id = ? AND JSON_CONTAINS(backup_codes, JSON_QUOTE(?))
        "#,
    )
    .bind(escaped_hash)
    .bind(user_id)
    .bind(matched_hash)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    Ok(result.rows_affected() > 0)
}

pub async fn delete_secret_and_used_codes(
    executor: &mut MySqlConnection,
    user_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM totp_secrets WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *executor)
        .await
        .map_err(AppError::from)?;
    sqlx::query("DELETE FROM totp_used_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *executor)
        .await
        .map_err(AppError::from)?;

    Ok(())
}

pub async fn record_used_code_guarded(
    executor: &mut MySqlConnection,
    user_id: Uuid,
    code_hash: &[u8],
    used_at: DateTime<Utc>,
    window_end: DateTime<Utc>,
    prune_cutoff: DateTime<Utc>,
) -> Result<bool, AppError> {
    sqlx::query("DELETE FROM totp_used_codes WHERE user_id = ? AND used_at < ?")
        .bind(user_id)
        .bind(prune_cutoff)
        .execute(&mut *executor)
        .await
        .map_err(AppError::from)?;

    let id = Uuid::new_v4();
    let result = sqlx::query(
        r#"
        INSERT INTO totp_used_codes (id, user_id, code_hash, used_at)
        SELECT ?, ?, ?, ? WHERE UTC_TIMESTAMP(6) < ?
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(code_hash)
    .bind(used_at)
    .bind(window_end)
    .execute(executor)
    .await;

    match result {
        Ok(result) => Ok(result.rows_affected() > 0),
        Err(ref e) if crate::db::mysql::is_mysql_duplicate_key_error(e) => {
            Err(AppError::TotpCodeReplayed)
        }
        Err(e) => Err(AppError::from(e)),
    }
}

pub async fn peek_two_factor_token<'e, E>(
    executor: E,
    token_hash: &[u8],
) -> Result<Option<TwoFactorToken>, AppError>
where
    E: Executor<'e, Database = MySql>,
{
    sqlx::query_as::<MySql, TwoFactorToken>(
        r#"
        SELECT id, user_id, token_hash, credential_hash, expires_at
        FROM two_factor_tokens
        WHERE token_hash = ?
        "#,
    )
    .bind(token_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_totp_query_placeholders() {
        let q1 = "INSERT INTO totp_secrets (id, user_id, encrypted_secret, backup_codes, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, FALSE, ?, ?)";
        assert_eq!(q1.matches('?').count(), 6);

        let q2 =
            "INSERT INTO totp_used_codes (id, user_id, code_hash, used_at) VALUES (?, ?, ?, ?)";
        assert_eq!(q2.matches('?').count(), 4);

        let q3 = "INSERT INTO two_factor_tokens (id, user_id, token_hash, credential_hash, expires_at) VALUES (?, ?, ?, ?, ?)";
        assert_eq!(q3.matches('?').count(), 5);
    }

    #[test]
    fn json_search_escape_table() {
        let escaped = super::escape_json_search_pattern;
        assert_eq!(escaped(""), "");
        assert_eq!(escaped("plain"), "plain");
        assert_eq!(escaped("100%"), "100\\%");
        assert_eq!(escaped("a_b"), "a\\_b");
        assert_eq!(escaped("a\\b"), "a\\\\b");
        assert_eq!(escaped("%_\\"), "\\%\\_\\\\");
        assert_eq!(escaped("trailing\\"), "trailing\\\\");
    }
}
