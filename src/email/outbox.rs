use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use tracing::{error, info, warn};

use crate::db::models::{EMAIL_TYPE_PASSWORD_RESET, EMAIL_TYPE_VERIFICATION, EmailOutbox};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::db::store::{DatabaseStore, OutboxStore};
pub use crate::email::OutboxWorkerConfig;
use crate::email::hook::{SharedEmailSender, sanitize_error_str, sanitize_sender_error};
use crate::email::payload::{PasswordResetEmailPayload, VerificationEmailPayload};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::error::AppError;

/// Computes exponential backoff: `initial_backoff * 2^retry_count`, clamped at `max_backoff`.
pub fn calculate_backoff(
    retry_count: i32,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> Duration {
    let exponent = (retry_count.max(0) as u32).min(31);
    let factor = 2u32.saturating_pow(exponent);
    let backoff = initial_backoff.saturating_mul(factor);
    backoff.min(max_backoff)
}

// Backend reclaim treats `next_retry_at <= NOW()` as expired, so the
// deadline itself is already expired.
fn lease_expired(deadline: chrono::DateTime<Utc>, now: chrono::DateTime<Utc>) -> bool {
    now >= deadline
}

/// Atomically claims and processes a batch of pending outbox messages.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn process_outbox_batch(
    store: &dyn OutboxStore,
    sender: &Option<SharedEmailSender>,
    timeout: Duration,
    config: &OutboxWorkerConfig,
) -> Result<usize, AppError> {
    let Some(sender) = sender.as_ref() else {
        return Ok(0);
    };

    let messages = store
        .claim_pending_outbox(config.batch_size, config.lease_duration)
        .await?;
    if messages.is_empty() {
        return Ok(0);
    }

    let count = messages.len();
    for msg in messages {
        deliver_single_message(store, sender, msg, timeout, config).await;
    }

    Ok(count)
}

async fn deliver_single_message(
    store: &dyn OutboxStore,
    sender: &SharedEmailSender,
    msg: EmailOutbox,
    timeout: Duration,
    config: &OutboxWorkerConfig,
) {
    // Destructure to move `payload` instead of cloning it; only scalars are kept.
    let EmailOutbox {
        id,
        email_type,
        payload,
        retry_count,
        next_retry_at: lease_deadline,
        ..
    } = msg;
    if lease_expired(lease_deadline, Utc::now()) {
        warn!(
            op = "outbox_delivery",
            id = %id,
            "outbox lease expired before delivery; skipping for reclaim"
        );
        return;
    }
    let result = match email_type.as_str() {
        EMAIL_TYPE_VERIFICATION => {
            match serde_json::from_value::<VerificationEmailPayload>(payload) {
                Ok(payload) => {
                    tokio::time::timeout(timeout, sender.send_verification_email(payload)).await
                }
                Err(e) => {
                    // Serde errors carry no payload bytes, but sanitize at the
                    // persistence boundary anyway so `error_log` never depends on it.
                    let err_msg = sanitize_error_str(&format!("corrupt verification payload: {e}"));
                    error!(op = "outbox_delivery", id = %id, err = %err_msg);
                    mark_failed(store, id, lease_deadline, &err_msg).await;
                    return;
                }
            }
        }
        EMAIL_TYPE_PASSWORD_RESET => {
            match serde_json::from_value::<PasswordResetEmailPayload>(payload) {
                Ok(payload) => {
                    tokio::time::timeout(timeout, sender.send_password_reset_email(payload)).await
                }
                Err(e) => {
                    let err_msg =
                        sanitize_error_str(&format!("corrupt password reset payload: {e}"));
                    error!(op = "outbox_delivery", id = %id, err = %err_msg);
                    mark_failed(store, id, lease_deadline, &err_msg).await;
                    return;
                }
            }
        }
        unknown => {
            let err_msg = sanitize_error_str(&format!("unknown email type: {unknown}"));
            error!(op = "outbox_delivery", id = %id, err = %err_msg);
            mark_failed(store, id, lease_deadline, &err_msg).await;
            return;
        }
    };

    match result {
        // Lease misses stay log-only inside the store impls, so settle is fire-and-log.
        Ok(Ok(())) => {
            if lease_expired(lease_deadline, Utc::now()) {
                warn!(
                    op = "outbox_delivery",
                    id = %id,
                    "outbox lease expired after send; skipping sent settle for reclaim"
                );
            } else {
                match store.mark_outbox_sent(id, lease_deadline).await {
                    Ok(()) => {
                        info!(op = "outbox_delivery", id = %id, email_type = %email_type, "outbox email sent")
                    }
                    Err(e) => {
                        error!(op = "outbox_delivery", id = %id, err = %e, "database error marking sent")
                    }
                }
            }
        }
        Ok(Err(send_err)) => {
            let err_msg = format!("send error: {}", sanitize_sender_error(&send_err));
            handle_delivery_failure(store, id, lease_deadline, retry_count, &err_msg, config).await;
        }
        Err(_elapsed) => {
            let err_msg = "send timed out".to_string();
            handle_delivery_failure(store, id, lease_deadline, retry_count, &err_msg, config).await;
        }
    }
}

// Shared terminal-failure path: persists a sanitized `error_log` and logs it.
async fn mark_failed(
    store: &dyn OutboxStore,
    id: uuid::Uuid,
    lease_deadline: chrono::DateTime<Utc>,
    err_msg: &str,
) {
    if lease_expired(lease_deadline, Utc::now()) {
        warn!(
            op = "outbox_delivery",
            id = %id,
            "outbox lease expired; skipping failed settle for reclaim"
        );
        return;
    }
    if let Err(e) = store.mark_outbox_failed(id, lease_deadline, err_msg).await {
        error!(op = "outbox_delivery", id = %id, err = %e, "database error marking outbox as failed")
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
async fn handle_delivery_failure(
    store: &dyn OutboxStore,
    id: uuid::Uuid,
    lease_deadline: chrono::DateTime<Utc>,
    retry_count: i32,
    err_msg: &str,
    config: &OutboxWorkerConfig,
) {
    if lease_expired(lease_deadline, Utc::now()) {
        warn!(
            op = "outbox_delivery",
            id = %id,
            "outbox lease expired; skipping failure settle for reclaim"
        );
        return;
    }
    let next_retry_count = retry_count + 1;
    if next_retry_count >= config.max_retries as i32 {
        error!(
            op = "outbox_delivery",
            id = %id,
            retries = next_retry_count,
            err = %err_msg,
            "outbox delivery exhausted max retries; marked failed"
        );
        if let Err(e) = store.mark_outbox_failed(id, lease_deadline, err_msg).await {
            error!(
                op = "outbox_delivery",
                id = %id,
                err = %e,
                "database error marking outbox as failed"
            );
        }
    } else {
        let backoff = calculate_backoff(retry_count, config.initial_backoff, config.max_backoff);
        let next_retry_at =
            Utc::now() + ChronoDuration::from_std(backoff).unwrap_or(ChronoDuration::seconds(300));
        warn!(
            op = "outbox_delivery",
            id = %id,
            retries = next_retry_count,
            backoff_secs = backoff.as_secs(),
            err = %err_msg,
            "outbox delivery failed; scheduled retry with exponential backoff"
        );
        // Pass the incremented count through: the Mongo impl sets it, the SQL
        // impls increment past it to the same value.
        if let Err(e) = store
            .record_outbox_retry(id, lease_deadline, next_retry_count, next_retry_at, err_msg)
            .await
        {
            error!(
                op = "outbox_delivery",
                id = %id,
                err = %e,
                "database error recording outbox retry"
            );
        }
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
async fn drain_outbox_batches(
    store: &dyn OutboxStore,
    sender: &Option<SharedEmailSender>,
    timeout: Duration,
    config: &OutboxWorkerConfig,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) {
    loop {
        // Always finish the claimed batch; only then check shutdown before
        // claiming another. Under a large backlog an unconditional drain would
        // delay exit indefinitely, but an already-signalled shutdown must not
        // abandon the in-flight batch either.
        match process_outbox_batch(store, sender, timeout, config).await {
            Ok(count) if count >= config.batch_size as usize => {
                if shutdown.has_changed().unwrap_or(true) {
                    break;
                }
            }
            Ok(_) => break,
            Err(e) => {
                error!(err = %e, "outbox batch processing error");
                break;
            }
        }
    }
}

/// Runs the background outbox polling loop until the process ends.
///
/// Prefer [`run_outbox_worker_until`] when the host supports graceful
/// shutdown; this wrapper never signals shutdown so the loop is infinite.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn run_outbox_worker(
    store: Arc<dyn DatabaseStore>,
    sender: Option<SharedEmailSender>,
    timeout: Duration,
    config: OutboxWorkerConfig,
    notify: Arc<tokio::sync::Notify>,
) {
    let (_shutdown_guard, shutdown) = tokio::sync::watch::channel(false);
    run_outbox_worker_until(store, sender, timeout, config, notify, shutdown).await;
}

/// Runs every log-only maintenance reap; one failure never blocks the rest
/// or delivery. Failed rows reuse `sent_retention` (age from `failed_at`).
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
async fn run_outbox_maintenance(
    store: &dyn DatabaseStore,
    config: &OutboxWorkerConfig,
    startup: bool,
) {
    let phase = if startup { " on startup" } else { "" };
    if startup
        && let Err(e) = store
            .outbox()
            .recover_stale_processing(config.lease_duration)
            .await
    {
        error!(err = %e, "failed to recover stale outbox processing records{phase}");
    }
    if let Err(e) = store.sessions().delete_expired_sessions().await {
        error!(err = %e, "failed to delete expired sessions{phase}");
    }
    if let Err(e) = store.tokens().delete_expired_verification_tokens().await {
        error!(err = %e, "failed to delete expired verification tokens{phase}");
    }
    if let Err(e) = store.tokens().delete_expired_password_reset_tokens().await {
        error!(err = %e, "failed to delete expired password reset tokens{phase}");
    }
    if let Err(e) = store
        .outbox()
        .cleanup_sent_outbox(config.sent_retention)
        .await
    {
        error!(err = %e, "failed to cleanup sent outbox records{phase}");
    }
    if let Err(e) = store
        .outbox()
        .cleanup_failed_outbox(config.sent_retention)
        .await
    {
        error!(err = %e, "failed to cleanup failed outbox records{phase}");
    }
    // Same `expires_at <= NOW()` predicate as the retired pool-typed
    // `prune_expired_challenges`, routed through each backend's `TotpStore`.
    if let Err(e) = store.totp().prune_expired_two_factor_tokens().await {
        error!(err = %e, "failed to prune expired two-factor challenge tokens{phase}");
    }
}

/// Same as [`run_outbox_worker`], but each loop iteration also watches
/// `shutdown`: sending any value (or dropping the sender) breaks the loop
/// after the in-flight drain completes, so no claimed message is abandoned.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn run_outbox_worker_until(
    store: Arc<dyn DatabaseStore>,
    sender: Option<SharedEmailSender>,
    timeout: Duration,
    config: OutboxWorkerConfig,
    notify: Arc<tokio::sync::Notify>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    run_outbox_maintenance(&*store, &config, true).await;

    // Drain existing pending records immediately on startup before sleeping
    drain_outbox_batches(store.outbox(), &sender, timeout, &config, &shutdown).await;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(config.poll_interval) => {}
            _ = notify.notified() => {}
            _ = shutdown.changed() => {
                break;
            }
        }

        drain_outbox_batches(store.outbox(), &sender, timeout, &config, &shutdown).await;
        run_outbox_maintenance(&*store, &config, false).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "postgres")]
    use sqlx::PgPool;

    // In-memory `OutboxStore` so the claim→deliver→settle flow is covered
    // without a database; per-backend SQL semantics stay with the PG
    // integration tests below.
    #[derive(Debug)]
    struct FakeOutboxStore {
        rows: std::sync::Mutex<Vec<EmailOutbox>>,
    }

    impl FakeOutboxStore {
        fn with_rows(rows: Vec<EmailOutbox>) -> Self {
            Self {
                rows: std::sync::Mutex::new(rows),
            }
        }

        fn row(&self, id: uuid::Uuid) -> EmailOutbox {
            self.rows
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .expect("test row present")
        }
    }

    fn fake_msg(email_type: &str, payload: serde_json::Value) -> EmailOutbox {
        EmailOutbox {
            id: uuid::Uuid::new_v4(),
            recipient: "fake@example.com".into(),
            email_type: email_type.into(),
            payload,
            status: crate::db::models::OUTBOX_STATUS_PENDING.into(),
            retry_count: 0,
            next_retry_at: Utc::now() - ChronoDuration::seconds(1),
            created_at: Utc::now(),
            sent_at: None,
            failed_at: None,
            error_log: None,
        }
    }

    fn verification_payload_value() -> serde_json::Value {
        serde_json::json!({
            "user_id": uuid::Uuid::new_v4(),
            "to": "fake@example.com",
            "token": "tok",
            "url": "https://example.com",
            "expires_at": Utc::now(),
        })
    }

    #[async_trait::async_trait]
    impl crate::db::store::OutboxStore for FakeOutboxStore {
        async fn insert_outbox(
            &self,
            recipient: &str,
            email_type: &str,
            payload: serde_json::Value,
        ) -> Result<EmailOutbox, AppError> {
            let mut msg = fake_msg(email_type, payload);
            msg.recipient = recipient.into();
            self.rows.lock().unwrap().push(msg.clone());
            Ok(msg)
        }

        async fn claim_pending_outbox(
            &self,
            batch_size: u32,
            lock_duration: Duration,
        ) -> Result<Vec<EmailOutbox>, AppError> {
            let now = Utc::now();
            let lease_deadline =
                now + ChronoDuration::from_std(lock_duration).unwrap_or(ChronoDuration::zero());
            let mut rows = self.rows.lock().unwrap();
            let mut claimed = Vec::new();
            for row in rows.iter_mut() {
                if claimed.len() >= batch_size as usize {
                    break;
                }
                let reclaimable = row.status == crate::db::models::OUTBOX_STATUS_PROCESSING
                    && row.next_retry_at <= now;
                let claimable = row.status == crate::db::models::OUTBOX_STATUS_PENDING
                    && row.next_retry_at <= now;
                if reclaimable || claimable {
                    row.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
                    row.next_retry_at = lease_deadline;
                    claimed.push(row.clone());
                }
            }
            Ok(claimed)
        }

        async fn mark_outbox_sent(
            &self,
            id: uuid::Uuid,
            lease_deadline: chrono::DateTime<Utc>,
        ) -> Result<(), AppError> {
            let mut rows = self.rows.lock().unwrap();
            match rows.iter_mut().find(|r| r.id == id) {
                Some(row)
                    if row.status == crate::db::models::OUTBOX_STATUS_PROCESSING
                        && row.next_retry_at == lease_deadline =>
                {
                    row.status = crate::db::models::OUTBOX_STATUS_SENT.into();
                    row.sent_at = Some(Utc::now());
                    Ok(())
                }
                // Lost lease stays log-only, mirroring the backend impls.
                Some(_) | None => Ok(()),
            }
        }

        async fn record_outbox_retry(
            &self,
            id: uuid::Uuid,
            lease_deadline: chrono::DateTime<Utc>,
            retry_count: i32,
            next_retry_at: chrono::DateTime<Utc>,
            error_log: &str,
        ) -> Result<(), AppError> {
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.iter_mut().find(|r| r.id == id)
                && row.status == crate::db::models::OUTBOX_STATUS_PROCESSING
                && row.next_retry_at == lease_deadline
            {
                row.retry_count = retry_count;
                row.next_retry_at = next_retry_at;
                row.error_log = Some(error_log.into());
                row.status = crate::db::models::OUTBOX_STATUS_PENDING.into();
            }
            Ok(())
        }

        async fn mark_outbox_failed(
            &self,
            id: uuid::Uuid,
            lease_deadline: chrono::DateTime<Utc>,
            error_log: &str,
        ) -> Result<(), AppError> {
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.iter_mut().find(|r| r.id == id)
                && row.status == crate::db::models::OUTBOX_STATUS_PROCESSING
                && row.next_retry_at == lease_deadline
            {
                row.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
                row.failed_at = Some(Utc::now());
                row.error_log = Some(error_log.into());
            }
            Ok(())
        }

        async fn cleanup_sent_outbox(&self, _retention: Duration) -> Result<u64, AppError> {
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|r| r.status != crate::db::models::OUTBOX_STATUS_SENT);
            Ok((before - rows.len()) as u64)
        }

        async fn cleanup_failed_outbox(&self, retention: Duration) -> Result<u64, AppError> {
            let cutoff =
                Utc::now() - ChronoDuration::from_std(retention).unwrap_or(ChronoDuration::days(7));
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|r| {
                !(r.status == crate::db::models::OUTBOX_STATUS_FAILED
                    && r.failed_at.is_some_and(|failed_at| failed_at < cutoff))
            });
            Ok((before - rows.len()) as u64)
        }

        async fn recover_stale_processing(&self, _stale: Duration) -> Result<u64, AppError> {
            let now = Utc::now();
            let mut rows = self.rows.lock().unwrap();
            let mut recovered = 0;
            for row in rows.iter_mut() {
                if row.status == crate::db::models::OUTBOX_STATUS_PROCESSING
                    && row.next_retry_at <= now
                {
                    row.status = crate::db::models::OUTBOX_STATUS_PENDING.into();
                    recovered += 1;
                }
            }
            Ok(recovered)
        }
    }

    #[derive(Debug, Default)]
    struct FakeSessionStore {
        expiries: std::sync::Mutex<Vec<(uuid::Uuid, chrono::DateTime<Utc>)>>,
    }

    impl FakeSessionStore {
        fn contains(&self, id: uuid::Uuid) -> bool {
            self.expiries
                .lock()
                .unwrap()
                .iter()
                .any(|(row_id, _)| *row_id == id)
        }
    }

    #[async_trait::async_trait]
    impl crate::db::store::SessionStore for FakeSessionStore {
        async fn create_session(
            &self,
            _user_id: uuid::Uuid,
            _token_hash: &str,
            _session_type: &str,
            _csrf_token: Option<&str>,
            _absolute_expires_at: chrono::DateTime<Utc>,
        ) -> Result<crate::db::models::Session, AppError> {
            Err(AppError::Internal)
        }
        async fn get_session_by_token_hash(
            &self,
            _token_hash: &str,
        ) -> Result<Option<crate::db::models::Session>, AppError> {
            Ok(None)
        }
        async fn touch_session(
            &self,
            _session_id: uuid::Uuid,
            _last_active_at: chrono::DateTime<Utc>,
        ) -> Result<(), AppError> {
            Ok(())
        }
        async fn rotate_session(
            &self,
            _session_id: uuid::Uuid,
            _new_token_hash: &str,
            _new_csrf_token: Option<&str>,
            _last_active_at: chrono::DateTime<Utc>,
        ) -> Result<(), AppError> {
            Ok(())
        }
        async fn delete_session(&self, _session_id: uuid::Uuid) -> Result<(), AppError> {
            Ok(())
        }
        async fn delete_by_token_hash(&self, _token_hash: &str) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn delete_user_sessions(&self, _user_id: uuid::Uuid) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn list_user_sessions(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<Vec<crate::db::models::Session>, AppError> {
            Ok(Vec::new())
        }
        async fn delete_expired_sessions(&self) -> Result<u64, AppError> {
            let now = Utc::now();
            let mut rows = self.expiries.lock().unwrap();
            let before = rows.len();
            rows.retain(|(_, expires_at)| *expires_at > now);
            Ok((before - rows.len()) as u64)
        }
        async fn get_session_locked(
            &self,
            _token_hash: &str,
            _user_id: uuid::Uuid,
        ) -> Result<Option<crate::db::models::Session>, AppError> {
            Ok(None)
        }
    }

    #[derive(Debug, Default)]
    struct FakeTokenStore {
        verification: std::sync::Mutex<Vec<(Vec<u8>, chrono::DateTime<Utc>)>>,
        reset: std::sync::Mutex<Vec<(Vec<u8>, chrono::DateTime<Utc>)>>,
    }

    impl FakeTokenStore {
        fn contains_verification(&self, token_hash: &[u8]) -> bool {
            self.verification
                .lock()
                .unwrap()
                .iter()
                .any(|(row_hash, _)| row_hash == token_hash)
        }

        fn contains_reset(&self, token_hash: &[u8]) -> bool {
            self.reset
                .lock()
                .unwrap()
                .iter()
                .any(|(row_hash, _)| row_hash == token_hash)
        }
    }

    #[async_trait::async_trait]
    impl crate::db::store::TokenStore for FakeTokenStore {
        async fn create_verification_token(
            &self,
            _user_id: uuid::Uuid,
            _token_hash: &[u8],
            _expires_at: chrono::DateTime<Utc>,
        ) -> Result<crate::db::models::VerificationToken, AppError> {
            Err(AppError::Internal)
        }
        async fn consume_verification_token(
            &self,
            _token_hash: &[u8],
        ) -> Result<Option<crate::db::models::VerificationToken>, AppError> {
            Ok(None)
        }
        async fn create_password_reset_token(
            &self,
            _user_id: uuid::Uuid,
            _token_hash: &[u8],
            _expires_at: chrono::DateTime<Utc>,
        ) -> Result<crate::db::models::PasswordResetToken, AppError> {
            Err(AppError::Internal)
        }
        async fn consume_password_reset_token(
            &self,
            _token_hash: &[u8],
        ) -> Result<Option<crate::db::models::PasswordResetToken>, AppError> {
            Ok(None)
        }
        async fn delete_user_password_reset_tokens(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn delete_verification_tokens_for_user(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError> {
            let now = Utc::now();
            let mut rows = self.verification.lock().unwrap();
            let before = rows.len();
            rows.retain(|(_, expires_at)| *expires_at > now);
            Ok((before - rows.len()) as u64)
        }
        async fn delete_expired_password_reset_tokens(&self) -> Result<u64, AppError> {
            let now = Utc::now();
            let mut rows = self.reset.lock().unwrap();
            let before = rows.len();
            rows.retain(|(_, expires_at)| *expires_at > now);
            Ok((before - rows.len()) as u64)
        }
    }

    #[derive(Debug, Default)]
    struct FakeUserStore;

    #[async_trait::async_trait]
    impl crate::db::store::UserStore for FakeUserStore {
        async fn create_user(
            &self,
            _email: &str,
            _password_hash: &str,
        ) -> Result<crate::db::models::User, AppError> {
            Err(AppError::Internal)
        }
        async fn get_user_by_id(
            &self,
            _id: uuid::Uuid,
        ) -> Result<Option<crate::db::models::User>, AppError> {
            Ok(None)
        }
        async fn get_user_by_email(
            &self,
            _email: &str,
        ) -> Result<Option<crate::db::models::User>, AppError> {
            Ok(None)
        }
        async fn set_email_verified(
            &self,
            _user_id: uuid::Uuid,
            _verified: bool,
        ) -> Result<(), AppError> {
            Ok(())
        }
        async fn update_password_hash(
            &self,
            _user_id: uuid::Uuid,
            _new_hash: &str,
        ) -> Result<(), AppError> {
            Ok(())
        }
        async fn delete_user(&self, _user_id: uuid::Uuid) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn get_password_hash_locked(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<Option<String>, AppError> {
            Ok(None)
        }
        async fn get_email_verified_locked(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<Option<bool>, AppError> {
            Ok(None)
        }
    }

    #[derive(Debug, Default)]
    struct FakeOAuthStore;

    #[async_trait::async_trait]
    impl crate::db::store::OAuthStore for FakeOAuthStore {
        async fn get_account(
            &self,
            _provider_id: &str,
            _provider_user_id: &str,
        ) -> Result<Option<crate::db::models::OAuthAccount>, AppError> {
            Ok(None)
        }
        async fn list_accounts_for_user(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<Vec<crate::db::models::OAuthAccount>, AppError> {
            Ok(Vec::new())
        }
        async fn link_account(
            &self,
            _user_id: uuid::Uuid,
            _provider_id: &str,
            _provider_user_id: &str,
            _email: &str,
        ) -> Result<crate::db::models::OAuthAccount, AppError> {
            Err(AppError::Internal)
        }
        async fn unlink_account(
            &self,
            _user_id: uuid::Uuid,
            _provider_id: &str,
        ) -> Result<bool, AppError> {
            Ok(false)
        }
    }

    #[derive(Debug, Default)]
    struct FakeTotpStore;

    #[async_trait::async_trait]
    impl crate::db::store::TotpStore for FakeTotpStore {
        async fn get_secret(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<Option<crate::db::models::TotpSecret>, AppError> {
            Ok(None)
        }
        async fn upsert_secret(
            &self,
            _user_id: uuid::Uuid,
            _encrypted_secret: &[u8],
            _backup_codes: serde_json::Value,
        ) -> Result<crate::db::models::TotpSecret, AppError> {
            Err(AppError::Internal)
        }
        async fn enable_totp(&self, _user_id: uuid::Uuid) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn disable_totp(&self, _user_id: uuid::Uuid) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn record_used_code(
            &self,
            _user_id: uuid::Uuid,
            _code_hash: &[u8],
        ) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn is_code_used(
            &self,
            _user_id: uuid::Uuid,
            _code_hash: &[u8],
        ) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn create_two_factor_token(
            &self,
            _user_id: uuid::Uuid,
            _token_hash: &[u8],
            _credential_hash: &str,
            _expires_at: chrono::DateTime<Utc>,
        ) -> Result<crate::db::models::TwoFactorToken, AppError> {
            Err(AppError::Internal)
        }
        async fn consume_two_factor_token(
            &self,
            _token_hash: &[u8],
        ) -> Result<Option<crate::db::models::TwoFactorToken>, AppError> {
            Ok(None)
        }
        async fn delete_two_factor_tokens_for_user(
            &self,
            _user_id: uuid::Uuid,
        ) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn prune_used_codes(&self, _max_age: Duration) -> Result<u64, AppError> {
            Ok(0)
        }
        async fn is_totp_enabled_locked(&self, _user_id: uuid::Uuid) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn activate_pending_secret(
            &self,
            _user_id: uuid::Uuid,
            _encrypted_secret: &[u8],
        ) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn consume_backup_code(
            &self,
            _user_id: uuid::Uuid,
            _matched_hash: &str,
        ) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn delete_secret_and_used_codes(&self, _user_id: uuid::Uuid) -> Result<(), AppError> {
            Ok(())
        }
        async fn record_used_code_guarded(
            &self,
            _user_id: uuid::Uuid,
            _code_hash: &[u8],
            _used_at: chrono::DateTime<Utc>,
            _window_end: chrono::DateTime<Utc>,
            _prune_cutoff: chrono::DateTime<Utc>,
        ) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn peek_two_factor_token(
            &self,
            _token_hash: &[u8],
        ) -> Result<Option<crate::db::models::TwoFactorToken>, AppError> {
            Ok(None)
        }
    }

    #[derive(Debug)]
    struct FakeSharedStateStore;

    #[async_trait::async_trait]
    impl crate::db::store::SharedStateStore for FakeSharedStateStore {
        async fn record_rate_hit(
            &self,
            _key: &str,
            _window: Duration,
            _max_attempts: u32,
            _cooldown: Option<Duration>,
            _max_entries: usize,
        ) -> Result<crate::db::store::RateHitOutcome, AppError> {
            Err(AppError::Internal)
        }
        async fn record_rate_hits_dual(
            &self,
            _first_key: &str,
            _first: crate::db::store::RateHitSpec,
            _second_key: &str,
            _second: crate::db::store::RateHitSpec,
            _max_entries: usize,
        ) -> Result<crate::db::store::DualRateHitOutcome, AppError> {
            Err(AppError::Internal)
        }
        async fn pop_rate_attempt(&self, _key: &str, _window: Duration) -> Result<(), AppError> {
            Err(AppError::Internal)
        }
        async fn reset_rate_key(&self, _key: &str) -> Result<(), AppError> {
            Err(AppError::Internal)
        }
        async fn remaining_cooldown(&self, _key: &str) -> Result<Option<u64>, AppError> {
            Err(AppError::Internal)
        }
        async fn prune_expired(&self) -> Result<u64, AppError> {
            Err(AppError::Internal)
        }
        async fn claim_oauth_state(
            &self,
            _token_hash: [u8; 32],
            _expires_at: chrono::DateTime<Utc>,
        ) -> Result<bool, AppError> {
            Err(AppError::Internal)
        }
    }

    #[derive(Debug)]
    struct FakeDatabaseStore {
        users: FakeUserStore,
        sessions: Arc<FakeSessionStore>,
        tokens: Arc<FakeTokenStore>,
        outbox: Arc<FakeOutboxStore>,
        oauth: FakeOAuthStore,
        totp: FakeTotpStore,
    }

    #[async_trait::async_trait]
    impl crate::db::store::DatabaseStore for FakeDatabaseStore {
        fn backend(&self) -> crate::config::DatabaseBackend {
            crate::config::DatabaseBackend::Postgres
        }
        fn users(&self) -> &dyn crate::db::store::UserStore {
            &self.users
        }
        fn sessions(&self) -> &dyn crate::db::store::SessionStore {
            &*self.sessions
        }
        fn tokens(&self) -> &dyn crate::db::store::TokenStore {
            &*self.tokens
        }
        fn outbox(&self) -> &dyn crate::db::store::OutboxStore {
            &*self.outbox
        }
        fn oauth(&self) -> &dyn crate::db::store::OAuthStore {
            &self.oauth
        }
        fn totp(&self) -> &dyn crate::db::store::TotpStore {
            &self.totp
        }
        fn shared_state_store(&self) -> std::sync::Arc<dyn crate::db::store::SharedStateStore> {
            std::sync::Arc::new(FakeSharedStateStore)
        }
        async fn begin(&self) -> Result<Box<dyn crate::db::store::StoreTx>, AppError> {
            Err(AppError::Internal)
        }
        async fn ping(&self) -> Result<(), AppError> {
            Ok(())
        }
    }

    struct FakeSender {
        calls: std::sync::Mutex<Vec<String>>,
        fail: bool,
    }

    impl FakeSender {
        fn ok() -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                fail: true,
            }
        }
    }

    #[async_trait::async_trait]
    impl crate::email::hook::EmailSender for FakeSender {
        async fn send_verification_email(
            &self,
            payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.calls.lock().unwrap().push(payload.to.clone());
            if self.fail {
                return Err("fake sender down".into());
            }
            Ok(())
        }

        async fn send_password_reset_email(
            &self,
            payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.calls.lock().unwrap().push(payload.to.clone());
            if self.fail {
                return Err("fake sender down".into());
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct GatedSender {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
        calls: std::sync::Mutex<Vec<String>>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl crate::email::hook::EmailSender for GatedSender {
        async fn send_verification_email(
            &self,
            payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.calls.lock().unwrap().push(payload.to.clone());
            self.entered.notify_one();
            self.release.notified().await;
            if self.fail {
                return Err("fake sender down".into());
            }
            Ok(())
        }

        async fn send_password_reset_email(
            &self,
            payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            self.calls.lock().unwrap().push(payload.to.clone());
            self.entered.notify_one();
            self.release.notified().await;
            if self.fail {
                return Err("fake sender down".into());
            }
            Ok(())
        }
    }

    // Worker A starts a gated send under a short lease; once its deadline
    // has passed B reclaims the row, then A's send is released. A's stale
    // settle must leave B's live claim untouched.
    async fn stale_worker_mid_send(
        fail: bool,
        max_retries: u32,
    ) -> (
        Arc<FakeOutboxStore>,
        uuid::Uuid,
        EmailOutbox,
        Arc<GatedSender>,
    ) {
        use crate::db::store::OutboxStore as _;

        let store = Arc::new(FakeOutboxStore::with_rows(vec![fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        )]));
        let a_claimed = store
            .claim_pending_outbox(1, Duration::from_secs(5))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let id = a_claimed.id;
        let a_deadline = a_claimed.next_retry_at;
        let gated = Arc::new(GatedSender {
            fail,
            ..Default::default()
        });
        let sender: SharedEmailSender = gated.clone();
        let config = OutboxWorkerConfig {
            max_retries,
            ..OutboxWorkerConfig::default()
        };
        let task_store = store.clone();
        let task = tokio::spawn(async move {
            deliver_single_message(
                &*task_store,
                &sender,
                a_claimed,
                Duration::from_secs(5),
                &config,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(5), gated.entered.notified())
            .await
            .expect("stale worker send must start");
        while Utc::now() < a_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let b_claimed = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(b_claimed.id, id);
        gated.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("stale worker must finish")
            .expect("stale worker task panicked");

        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PROCESSING);
        assert_eq!(row.next_retry_at, b_claimed.next_retry_at);
        assert_eq!(row.retry_count, 0);
        assert!(row.error_log.is_none());
        assert!(row.sent_at.is_none());
        (store, id, b_claimed, gated)
    }

    #[tokio::test]
    async fn fake_claim_stamps_lease_and_reclaims_expired_only() {
        use crate::db::store::OutboxStore as _;

        let mut expired = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        expired.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        expired.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        let expired_id = expired.id;
        let mut live = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        live.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        live.next_retry_at = Utc::now() + ChronoDuration::seconds(60);
        let live_id = live.id;
        let store = FakeOutboxStore::with_rows(vec![expired, live]);

        assert!(
            store
                .claim_pending_outbox(0, Duration::from_secs(30))
                .await
                .unwrap()
                .is_empty()
        );
        let claimed = store
            .claim_pending_outbox(10, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, expired_id);
        assert!(claimed[0].next_retry_at > Utc::now());
        assert_eq!(
            store.row(live_id).status,
            crate::db::models::OUTBOX_STATUS_PROCESSING
        );
        assert!(store.row(live_id).next_retry_at > Utc::now() + ChronoDuration::seconds(30));
    }

    #[tokio::test]
    async fn batch_claim_delivers_and_marks_sent() {
        let store = FakeOutboxStore::with_rows(vec![
            fake_msg(
                crate::db::models::EMAIL_TYPE_VERIFICATION,
                verification_payload_value(),
            ),
            fake_msg(
                crate::db::models::EMAIL_TYPE_VERIFICATION,
                verification_payload_value(),
            ),
        ]);
        let fake_sender = Arc::new(FakeSender::ok());
        let sender: SharedEmailSender = fake_sender.clone();
        let count = process_outbox_batch(
            &store,
            &Some(sender.clone()),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await
        .expect("batch processes");
        assert_eq!(count, 2);
        assert_eq!(fake_sender.calls.lock().unwrap().len(), 2);
        for row in store.rows.lock().unwrap().iter() {
            assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_SENT);
        }
    }

    #[tokio::test]
    async fn exhausted_retries_mark_failed() {
        let mut msg = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() + ChronoDuration::seconds(60);
        let id = msg.id;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender: SharedEmailSender = Arc::new(FakeSender::failing());
        let config = OutboxWorkerConfig {
            max_retries: 1,
            ..OutboxWorkerConfig::default()
        };
        deliver_single_message(
            &store,
            &sender,
            store.row(id),
            Duration::from_secs(1),
            &config,
        )
        .await;
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_FAILED);
        assert!(
            row.error_log
                .unwrap_or_default()
                .contains("fake sender down")
        );
    }

    #[tokio::test]
    async fn failed_send_schedules_retry_with_backoff() {
        let mut msg = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() + ChronoDuration::seconds(60);
        let id = msg.id;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender: SharedEmailSender = Arc::new(FakeSender::failing());
        deliver_single_message(
            &store,
            &sender,
            store.row(id),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PENDING);
        assert_eq!(row.retry_count, 1);
        assert!(row.next_retry_at > Utc::now());
    }

    #[tokio::test]
    async fn corrupt_payload_marks_failed_without_sender_call() {
        let mut msg = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            serde_json::json!({"corrupt": true}),
        );
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() + ChronoDuration::seconds(60);
        let id = msg.id;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(sender.clone() as SharedEmailSender),
            store.row(id),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_FAILED);
        assert!(sender.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_type_marks_failed() {
        let mut msg = fake_msg("unknown_notification", serde_json::json!({}));
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() + ChronoDuration::seconds(60);
        let id = msg.id;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender: SharedEmailSender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &sender,
            store.row(id),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert_eq!(
            store.row(id).status,
            crate::db::models::OUTBOX_STATUS_FAILED
        );
    }

    #[tokio::test]
    async fn expired_lease_at_start_skips_send_and_stays_reclaimable() {
        use crate::db::store::OutboxStore as _;

        let mut msg = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        let id = msg.id;
        let snapshot_deadline = msg.next_retry_at;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(sender.clone() as SharedEmailSender),
            store.row(id),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(sender.calls.lock().unwrap().is_empty());
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PROCESSING);
        assert_eq!(row.next_retry_at, snapshot_deadline);
        assert_eq!(row.retry_count, 0);
        assert!(row.error_log.is_none());

        // Deadline exactly at the delivery check counts as expired.
        let mut boundary = store.row(id);
        boundary.next_retry_at = Utc::now();
        let boundary_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(boundary_sender.clone() as SharedEmailSender),
            boundary,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(boundary_sender.calls.lock().unwrap().is_empty());

        let reclaimed = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].id, id);
        assert!(reclaimed[0].next_retry_at > Utc::now());
    }

    #[tokio::test]
    async fn expired_lease_skips_corrupt_settle() {
        let mut msg = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            serde_json::json!({"corrupt": true}),
        );
        msg.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        msg.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        let id = msg.id;
        let store = FakeOutboxStore::with_rows(vec![msg]);
        let sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(sender.clone() as SharedEmailSender),
            store.row(id),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(sender.calls.lock().unwrap().is_empty());
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PROCESSING);
        assert!(row.error_log.is_none());
    }

    #[tokio::test]
    async fn stale_sent_settle_preserves_reclaimer_claim() {
        let (store, id, b_claimed, gated) = stale_worker_mid_send(false, 3).await;
        assert_eq!(gated.calls.lock().unwrap().len(), 1);

        let b_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &*store,
            &(b_sender.clone() as SharedEmailSender),
            b_claimed,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert_eq!(b_sender.calls.lock().unwrap().len(), 1);
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_SENT);
        assert!(row.sent_at.is_some());
    }

    #[tokio::test]
    async fn stale_retry_settle_preserves_reclaimer_claim() {
        let default_max = OutboxWorkerConfig::default().max_retries;
        let (store, id, b_claimed, gated) = stale_worker_mid_send(true, default_max).await;
        assert_eq!(gated.calls.lock().unwrap().len(), 1);

        let b_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &*store,
            &(b_sender.clone() as SharedEmailSender),
            b_claimed,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_SENT);
        assert_eq!(row.retry_count, 0);
    }

    #[tokio::test]
    async fn stale_exhausted_settle_preserves_reclaimer_claim() {
        let (store, id, b_claimed, gated) = stale_worker_mid_send(true, 1).await;
        assert_eq!(gated.calls.lock().unwrap().len(), 1);

        let b_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &*store,
            &(b_sender.clone() as SharedEmailSender),
            b_claimed,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_SENT);
        assert_eq!(row.retry_count, 0);
        assert!(row.error_log.is_none());
    }

    #[tokio::test]
    async fn stale_attempt_preserves_reclaimer_retry_state() {
        use crate::db::store::OutboxStore as _;

        let store = FakeOutboxStore::with_rows(vec![fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        )]);
        let b_claimed = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let id = b_claimed.id;
        let b_sender = Arc::new(FakeSender::failing());
        deliver_single_message(
            &store,
            &(b_sender.clone() as SharedEmailSender),
            b_claimed.clone(),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let b_row = store.row(id);
        assert_eq!(b_row.status, crate::db::models::OUTBOX_STATUS_PENDING);
        assert_eq!(b_row.retry_count, 1);

        let mut stale = b_claimed;
        stale.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        let a_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(a_sender.clone() as SharedEmailSender),
            stale,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(a_sender.calls.lock().unwrap().is_empty());
        let row = store.row(id);
        assert_eq!(row.status, b_row.status);
        assert_eq!(row.retry_count, b_row.retry_count);
        assert_eq!(row.error_log, b_row.error_log);
        assert_eq!(row.next_retry_at, b_row.next_retry_at);
        assert!(row.sent_at.is_none());
    }

    #[tokio::test]
    async fn stale_corrupt_attempt_preserves_reclaimer_sent_state() {
        use crate::db::store::OutboxStore as _;

        let store = FakeOutboxStore::with_rows(vec![fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        )]);
        let a_claimed = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let id = a_claimed.id;
        {
            let mut rows = store.rows.lock().unwrap();
            let row = rows.iter_mut().find(|r| r.id == id).unwrap();
            row.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        }
        let b_claimed = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let b_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(b_sender.clone() as SharedEmailSender),
            b_claimed,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        let b_row = store.row(id);
        assert_eq!(b_row.status, crate::db::models::OUTBOX_STATUS_SENT);

        let mut stale = a_claimed;
        stale.next_retry_at = Utc::now() - ChronoDuration::seconds(1);
        stale.payload = serde_json::json!({"corrupt": true});
        let a_sender = Arc::new(FakeSender::ok());
        deliver_single_message(
            &store,
            &(a_sender.clone() as SharedEmailSender),
            stale.clone(),
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(a_sender.calls.lock().unwrap().is_empty());

        let mut stale_unknown = stale;
        stale_unknown.email_type = "unknown_notification".into();
        stale_unknown.payload = serde_json::json!({});
        deliver_single_message(
            &store,
            &(a_sender.clone() as SharedEmailSender),
            stale_unknown,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;
        assert!(a_sender.calls.lock().unwrap().is_empty());
        let row = store.row(id);
        assert_eq!(row.status, b_row.status);
        assert_eq!(row.retry_count, b_row.retry_count);
        assert_eq!(row.error_log, b_row.error_log);
        assert_eq!(row.sent_at, b_row.sent_at);
        assert_eq!(row.next_retry_at, b_row.next_retry_at);
    }

    #[tokio::test]
    async fn fake_cleanup_failed_uses_failure_age_not_creation_age() {
        use crate::db::store::OutboxStore as _;

        let now = Utc::now();
        let mut recent_failure = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        recent_failure.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
        recent_failure.created_at = now - ChronoDuration::days(10);
        recent_failure.failed_at = Some(now - ChronoDuration::days(1));
        let recent_id = recent_failure.id;

        let mut long_failure = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        long_failure.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
        long_failure.created_at = now - ChronoDuration::hours(1);
        long_failure.failed_at = Some(now - ChronoDuration::days(10));
        let long_id = long_failure.id;

        let mut null_failure = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        null_failure.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
        null_failure.created_at = now - ChronoDuration::days(10);
        let null_id = null_failure.id;

        let store = FakeOutboxStore::with_rows(vec![recent_failure, long_failure, null_failure]);
        let deleted = store
            .cleanup_failed_outbox(Duration::from_secs(7 * 24 * 3600))
            .await
            .expect("cleanup failed outbox");
        assert_eq!(deleted, 1);
        let remaining: Vec<uuid::Uuid> = store
            .rows
            .lock()
            .unwrap()
            .iter()
            .map(|row| row.id)
            .collect();
        assert!(remaining.contains(&recent_id));
        assert!(!remaining.contains(&long_id));
        assert!(remaining.contains(&null_id));
    }

    #[tokio::test]
    async fn worker_reaps_expired_sessions_tokens_and_failed_rows() {
        let now = Utc::now();
        let expired_session = uuid::Uuid::new_v4();
        let live_session = uuid::Uuid::new_v4();
        let sessions = Arc::new(FakeSessionStore {
            expiries: std::sync::Mutex::new(vec![
                (expired_session, now - ChronoDuration::hours(1)),
                (live_session, now + ChronoDuration::hours(1)),
            ]),
        });
        let expired_token = vec![1u8; 32];
        let live_token = vec![2u8; 32];
        let expired_reset = vec![3u8; 32];
        let live_reset = vec![4u8; 32];
        let tokens = Arc::new(FakeTokenStore {
            verification: std::sync::Mutex::new(vec![
                (expired_token.clone(), now - ChronoDuration::hours(1)),
                (live_token.clone(), now + ChronoDuration::hours(1)),
            ]),
            reset: std::sync::Mutex::new(vec![
                (expired_reset.clone(), now - ChronoDuration::hours(1)),
                (live_reset.clone(), now + ChronoDuration::hours(1)),
            ]),
        });

        let mut old_failed = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        old_failed.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
        old_failed.created_at = now - ChronoDuration::days(10);
        old_failed.failed_at = Some(now - ChronoDuration::days(10));
        let old_failed_id = old_failed.id;
        let mut fresh_failed = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        fresh_failed.status = crate::db::models::OUTBOX_STATUS_FAILED.into();
        let fresh_failed_id = fresh_failed.id;
        let mut leased = fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        );
        leased.status = crate::db::models::OUTBOX_STATUS_PROCESSING.into();
        leased.created_at = now - ChronoDuration::days(10);
        leased.next_retry_at = now + ChronoDuration::hours(1);
        let leased_id = leased.id;
        let outbox = Arc::new(FakeOutboxStore::with_rows(vec![
            old_failed,
            fresh_failed,
            leased,
        ]));
        let outbox_contains =
            |id: uuid::Uuid| outbox.rows.lock().unwrap().iter().any(|row| row.id == id);

        let store: Arc<dyn DatabaseStore> = Arc::new(FakeDatabaseStore {
            users: FakeUserStore,
            sessions: sessions.clone(),
            tokens: tokens.clone(),
            outbox: outbox.clone(),
            oauth: FakeOAuthStore,
            totp: FakeTotpStore,
        });
        let notify = Arc::new(tokio::sync::Notify::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(run_outbox_worker_until(
            store,
            None,
            Duration::from_secs(1),
            OutboxWorkerConfig::default(),
            notify.clone(),
            shutdown_rx,
        ));

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !sessions.contains(expired_session)
                    && !tokens.contains_verification(&expired_token)
                    && !tokens.contains_reset(&expired_reset)
                    && !outbox_contains(old_failed_id)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("startup maintenance must reap expired rows");

        assert!(sessions.contains(live_session), "live session must survive");
        assert!(
            tokens.contains_verification(&live_token),
            "live verification token must survive"
        );
        assert!(
            !tokens.contains_reset(&expired_reset),
            "expired reset token must be reaped"
        );
        assert!(
            tokens.contains_reset(&live_reset),
            "live reset token must survive"
        );
        assert!(
            outbox_contains(fresh_failed_id),
            "fresh failed row must survive"
        );
        let leased_row = outbox
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|row| row.id == leased_id)
            .cloned()
            .expect("leased row must survive");
        assert_eq!(
            leased_row.status,
            crate::db::models::OUTBOX_STATUS_PROCESSING
        );

        let tick_session = uuid::Uuid::new_v4();
        sessions
            .expiries
            .lock()
            .unwrap()
            .push((tick_session, Utc::now() - ChronoDuration::hours(1)));
        notify.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !sessions.contains(tick_session) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("poll maintenance must reap rows expired after startup");

        shutdown_tx.send(true).expect("signal shutdown");
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("worker stops after shutdown")
            .expect("worker join");
    }

    #[tokio::test]
    async fn settle_with_first_deadline_after_reclaim_is_noop() {
        use crate::db::store::OutboxStore as _;

        let store = FakeOutboxStore::with_rows(vec![fake_msg(
            crate::db::models::EMAIL_TYPE_VERIFICATION,
            verification_payload_value(),
        )]);
        let first = store
            .claim_pending_outbox(1, Duration::from_secs(5))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let id = first.id;
        {
            let mut rows = store.rows.lock().unwrap();
            rows.iter_mut().find(|r| r.id == id).unwrap().next_retry_at =
                Utc::now() - ChronoDuration::seconds(1);
        }
        let second = store
            .claim_pending_outbox(1, Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_ne!(first.next_retry_at, second.next_retry_at);
        store
            .mark_outbox_sent(id, first.next_retry_at)
            .await
            .unwrap();
        store
            .record_outbox_retry(
                id,
                first.next_retry_at,
                1,
                Utc::now() + ChronoDuration::seconds(30),
                "stale error",
            )
            .await
            .unwrap();
        store
            .mark_outbox_failed(id, first.next_retry_at, "stale fatal")
            .await
            .unwrap();
        let row = store.row(id);
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PROCESSING);
        assert_eq!(row.next_retry_at, second.next_retry_at);
        assert_eq!(row.retry_count, 0);
        assert!(row.error_log.is_none());
        assert!(row.sent_at.is_none());
        assert!(row.failed_at.is_none());
    }

    #[test]
    fn lease_expired_boundary() {
        let now = Utc::now();
        assert!(lease_expired(now, now));
        assert!(!lease_expired(now + ChronoDuration::seconds(1), now));
        assert!(lease_expired(now - ChronoDuration::seconds(1), now));
    }

    #[test]
    fn test_calculate_backoff_exponential() {
        let initial = Duration::from_secs(1);
        let max = Duration::from_secs(60);

        assert_eq!(calculate_backoff(0, initial, max), Duration::from_secs(1));
        assert_eq!(calculate_backoff(1, initial, max), Duration::from_secs(2));
        assert_eq!(calculate_backoff(2, initial, max), Duration::from_secs(4));
        assert_eq!(calculate_backoff(3, initial, max), Duration::from_secs(8));
        assert_eq!(calculate_backoff(4, initial, max), Duration::from_secs(16));
        assert_eq!(calculate_backoff(5, initial, max), Duration::from_secs(32));
        assert_eq!(calculate_backoff(6, initial, max), Duration::from_secs(60)); // capped at max
    }

    #[test]
    fn test_calculate_backoff_fractional_seconds() {
        let initial = Duration::from_millis(500);
        let max = Duration::from_secs(10);
        assert_eq!(
            calculate_backoff(0, initial, max),
            Duration::from_millis(500)
        );
        assert_eq!(
            calculate_backoff(1, initial, max),
            Duration::from_millis(1000)
        );
        assert_eq!(
            calculate_backoff(2, initial, max),
            Duration::from_millis(2000)
        );
        assert_eq!(
            calculate_backoff(3, initial, max),
            Duration::from_millis(4000)
        );
    }

    #[test]
    fn test_outbox_worker_config_retention_defaults_and_builder() {
        let config = OutboxWorkerConfig::default();
        assert_eq!(
            config.sent_retention,
            Duration::from_secs(crate::config::DEFAULT_OUTBOX_SENT_RETENTION_SECS)
        );

        let custom = config.with_sent_retention(Duration::from_secs(86400));
        assert_eq!(custom.sent_retention, Duration::from_secs(86400));
    }

    #[test]
    fn test_outbox_worker_config_lease_duration_builder() {
        let config = OutboxWorkerConfig::default();
        assert_eq!(config.lease_duration, Duration::from_secs(300));
        let custom = config.with_lease_duration(Duration::from_secs(45));
        assert_eq!(custom.lease_duration, Duration::from_secs(45));
    }

    #[cfg(feature = "postgres")]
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

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn deliver_single_message_handles_corrupt_verification_payload() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let row_id = uuid::Uuid::new_v4();
        let recipient = format!("corrupt_v_{}@example.com", row_id);
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'verification', '{"corrupt": true}'::jsonb, $3, 0, NOW() + INTERVAL '60 seconds')
            "#,
        )
        .bind(row_id)
        .bind(&recipient)
        .bind(crate::db::models::OUTBOX_STATUS_PROCESSING)
        .execute(&pool)
        .await
        .expect("insert corrupt verification outbox row");

        let msg = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();

        let sender: SharedEmailSender = Arc::new(crate::email::NoopEmailSender);
        deliver_single_message(
            store.outbox(),
            &sender,
            msg,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;

        let updated = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(updated.status, crate::db::models::OUTBOX_STATUS_FAILED);
        assert!(
            updated
                .error_log
                .as_deref()
                .unwrap_or("")
                .contains("corrupt verification payload")
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = $1")
            .bind(row_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn deliver_single_message_handles_corrupt_password_reset_payload() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let row_id = uuid::Uuid::new_v4();
        let recipient = format!("corrupt_pr_{}@example.com", row_id);
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'password_reset', '{"corrupt": true}'::jsonb, $3, 0, NOW() + INTERVAL '60 seconds')
            "#,
        )
        .bind(row_id)
        .bind(&recipient)
        .bind(crate::db::models::OUTBOX_STATUS_PROCESSING)
        .execute(&pool)
        .await
        .expect("insert corrupt password reset outbox row");

        let msg = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();

        let sender: SharedEmailSender = Arc::new(crate::email::NoopEmailSender);
        deliver_single_message(
            store.outbox(),
            &sender,
            msg,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;

        let updated = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(updated.status, crate::db::models::OUTBOX_STATUS_FAILED);
        assert!(
            updated
                .error_log
                .as_deref()
                .unwrap_or("")
                .contains("corrupt password reset payload")
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = $1")
            .bind(row_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn deliver_single_message_handles_unknown_email_type() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let row_id = uuid::Uuid::new_v4();
        let recipient = format!("unknown_type_{}@example.com", row_id);
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'unknown_notification', '{}'::jsonb, $3, 0, NOW() + INTERVAL '60 seconds')
            "#,
        )
        .bind(row_id)
        .bind(&recipient)
        .bind(crate::db::models::OUTBOX_STATUS_PROCESSING)
        .execute(&pool)
        .await
        .expect("insert unknown email type outbox row");

        let msg = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();

        let sender: SharedEmailSender = Arc::new(crate::email::NoopEmailSender);
        deliver_single_message(
            store.outbox(),
            &sender,
            msg,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;

        let updated = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(updated.status, crate::db::models::OUTBOX_STATUS_FAILED);
        assert!(
            updated
                .error_log
                .as_deref()
                .unwrap_or("")
                .contains("unknown email type: unknown_notification")
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = $1")
            .bind(row_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    struct HangingEmailSender;
    #[async_trait::async_trait]
    #[cfg(feature = "postgres")]
    impl crate::email::hook::EmailSender for HangingEmailSender {
        async fn send_verification_email(
            &self,
            _payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(())
        }
        async fn send_password_reset_email(
            &self,
            _payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(())
        }
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn deliver_single_message_handles_timeout() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let row_id = uuid::Uuid::new_v4();
        let recipient = format!("timeout_{}@example.com", row_id);
        let payload = serde_json::json!({
            "user_id": uuid::Uuid::new_v4(),
            "to": recipient,
            "token": "tok123",
            "url": "https://example.com",
            "expires_at": chrono::Utc::now()
        });
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'verification', $3, $4, 0, NOW() + INTERVAL '60 seconds')
            "#,
        )
        .bind(row_id)
        .bind(&recipient)
        .bind(payload)
        .bind(crate::db::models::OUTBOX_STATUS_PROCESSING)
        .execute(&pool)
        .await
        .expect("insert outbox row for timeout test");

        let msg = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();

        let sender: SharedEmailSender = Arc::new(HangingEmailSender);
        deliver_single_message(
            store.outbox(),
            &sender,
            msg,
            Duration::from_millis(10),
            &OutboxWorkerConfig::default(),
        )
        .await;

        let updated = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(updated.status, crate::db::models::OUTBOX_STATUS_PENDING);
        assert_eq!(updated.retry_count, 1);
        assert!(
            updated
                .error_log
                .as_deref()
                .unwrap_or("")
                .contains("send timed out")
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = $1")
            .bind(row_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn deliver_single_message_lost_lease_logs_warning_and_does_not_panic() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let row_id = uuid::Uuid::new_v4();
        let recipient = format!("lost_lease_{}@example.com", row_id);
        let payload = serde_json::json!({
            "user_id": uuid::Uuid::new_v4(),
            "to": recipient,
            "token": "tok123",
            "url": "https://example.com",
            "expires_at": chrono::Utc::now()
        });
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'verification', $3, $4, 0, NOW())
            "#,
        )
        .bind(row_id)
        .bind(&recipient)
        .bind(payload)
        .bind(crate::db::models::OUTBOX_STATUS_PENDING)
        .execute(&pool)
        .await
        .expect("insert outbox row for lost lease test");

        let msg = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();

        let sender: SharedEmailSender = Arc::new(crate::email::NoopEmailSender);
        deliver_single_message(
            store.outbox(),
            &sender,
            msg,
            Duration::from_secs(1),
            &OutboxWorkerConfig::default(),
        )
        .await;

        let row = crate::db::outbox::get_outbox_by_id(&pool, row_id)
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_PENDING);

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = $1")
            .bind(row_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn drain_outbox_batches_loops_until_empty() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };
        let store = crate::db::postgres::PostgresStore::new(pool.clone());

        let mut ids = Vec::new();
        for i in 0..3 {
            let id = uuid::Uuid::new_v4();
            let recipient = format!("multibatch_{i}_{}@example.com", id);
            let payload = serde_json::json!({
                "user_id": uuid::Uuid::new_v4(),
                "to": recipient,
                "token": "tok",
                "url": "https://example.com",
                "expires_at": chrono::Utc::now()
            });
            sqlx::query(
                r#"
                INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
                VALUES ($1, $2, 'verification', $3, $4, 0, NOW())
                "#,
            )
            .bind(id)
            .bind(&recipient)
            .bind(payload)
            .bind(crate::db::models::OUTBOX_STATUS_PENDING)
            .execute(&pool)
            .await
            .expect("insert outbox row");
            ids.push(id);
        }

        let sender: Option<SharedEmailSender> = Some(Arc::new(crate::email::NoopEmailSender));
        let config = OutboxWorkerConfig {
            batch_size: 1,
            ..OutboxWorkerConfig::default()
        };

        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        drain_outbox_batches(
            store.outbox(),
            &sender,
            Duration::from_secs(1),
            &config,
            &shutdown,
        )
        .await;

        for id in &ids {
            let row = crate::db::outbox::get_outbox_by_id(&pool, *id)
                .await
                .expect("fetch row")
                .unwrap();
            assert_eq!(row.status, crate::db::models::OUTBOX_STATUS_SENT);
        }

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&pool)
            .await;
    }

    #[derive(Default)]
    #[cfg(feature = "postgres")]
    struct GatedShutdownSender {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
        sends: std::sync::Mutex<usize>,
    }

    #[async_trait::async_trait]
    #[cfg(feature = "postgres")]
    impl crate::email::hook::EmailSender for GatedShutdownSender {
        async fn send_verification_email(
            &self,
            _payload: VerificationEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            *self.sends.lock().unwrap() += 1;
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }
        async fn send_password_reset_email(
            &self,
            _payload: PasswordResetEmailPayload,
        ) -> Result<(), crate::email::hook::DynError> {
            *self.sends.lock().unwrap() += 1;
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn drain_stops_claiming_after_shutdown() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = test_pool().await else {
            return;
        };

        let mut ids = Vec::new();
        for i in 0..2 {
            let id = uuid::Uuid::new_v4();
            let recipient = format!("shutdown_{i}_{}@example.com", id);
            let payload = serde_json::json!({
                "user_id": uuid::Uuid::new_v4(),
                "to": recipient,
                "token": "tok",
                "url": "https://example.com",
                "expires_at": chrono::Utc::now()
            });
            sqlx::query(
                r#"
                INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
                VALUES ($1, $2, 'verification', $3, $4, 0, NOW())
                "#,
            )
            .bind(id)
            .bind(&recipient)
            .bind(payload)
            .bind(crate::db::models::OUTBOX_STATUS_PENDING)
            .execute(&pool)
            .await
            .expect("insert outbox row");
            ids.push(id);
        }

        let sender = Arc::new(GatedShutdownSender::default());
        let gated: Option<SharedEmailSender> = Some(sender.clone());
        let config = OutboxWorkerConfig {
            batch_size: 1,
            ..OutboxWorkerConfig::default()
        };
        let (shutdown_tx, shutdown) = tokio::sync::watch::channel(false);

        // Signal shutdown while the first delivery is in flight: the drain
        // must finish that batch but never claim the second row.
        let drain_store = crate::db::postgres::PostgresStore::new(pool.clone());
        let drain = tokio::spawn(async move {
            drain_outbox_batches(
                drain_store.outbox(),
                &gated,
                Duration::from_secs(5),
                &config,
                &shutdown,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(5), sender.entered.notified())
            .await
            .expect("first delivery must start");
        shutdown_tx.send(true).expect("signal shutdown");
        sender.release.notify_one();
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("drain must exit")
            .expect("drain task panicked");

        assert_eq!(*sender.sends.lock().unwrap(), 1);
        let pending = crate::db::outbox::get_outbox_by_id(&pool, ids[1])
            .await
            .expect("fetch row")
            .unwrap();
        assert_eq!(
            pending.status,
            crate::db::models::OUTBOX_STATUS_PENDING,
            "second batch must stay unclaimed after shutdown"
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&pool)
            .await;
    }
}
