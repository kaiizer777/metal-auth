//! MongoDB implementation of [`OutboxStore`](crate::db::OutboxStore).

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use bson::{DateTime as BsonDateTime, doc};
use chrono::{DateTime, Utc};
use mongodb::{
    ClientSession, Database,
    options::{FindOneAndUpdateOptions, ReturnDocument},
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    db::{
        models::{
            EmailOutbox, OUTBOX_STATUS_FAILED, OUTBOX_STATUS_PENDING, OUTBOX_STATUS_PROCESSING,
            OUTBOX_STATUS_SENT,
        },
        mongo::{indexes::EMAIL_OUTBOX_COLLECTION, models::EmailOutboxDoc},
    },
    error::AppError,
};

pub async fn insert_outbox(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    recipient: &str,
    email_type: &str,
    payload: serde_json::Value,
) -> Result<EmailOutbox, AppError> {
    let now = Utc::now();
    let id = Uuid::new_v4();

    let doc = EmailOutboxDoc {
        id: bson::Uuid::from(id),
        recipient: recipient.to_string(),
        email_type: email_type.to_string(),
        payload,
        status: OUTBOX_STATUS_PENDING.to_string(),
        retry_count: 0,
        next_retry_at: BsonDateTime::from_chrono(now),
        created_at: BsonDateTime::from_chrono(now),
        sent_at: None,
        failed_at: None,
        error_log: None,
    };

    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    match session.as_deref_mut() {
        Some(s) => coll.insert_one(&doc).session(s).await,
        None => coll.insert_one(&doc).await,
    }
    .map_err(AppError::from)?;

    Ok(EmailOutbox::from(doc))
}

/// Atomically claims up to `batch_size` pending or expired outbox records.
///
/// Stops at `budget` and returns everything claimed so far: a claimed record is already
/// leased, so discarding it would delay its delivery until the lease expires. Each claim runs
/// on a detached task, so the one in flight at the deadline still completes; a record it
/// leases is reclaimed after `lock_duration`.
pub async fn claim_pending_outbox(
    db: &Database,
    session: Option<Arc<Mutex<ClientSession>>>,
    batch_size: u32,
    lock_duration: Duration,
    budget: Duration,
) -> Result<Vec<EmailOutbox>, AppError> {
    if batch_size == 0 {
        return Ok(Vec::new());
    }

    let deadline = Instant::now() + budget;
    let lock_chrono =
        chrono::Duration::from_std(lock_duration).unwrap_or(chrono::Duration::seconds(60));

    let options = FindOneAndUpdateOptions::builder()
        .sort(doc! { "next_retry_at": 1, "_id": 1 })
        .return_document(ReturnDocument::After)
        .build();

    let mut claimed_ids = Vec::with_capacity(batch_size as usize);
    let mut claimed_items = Vec::with_capacity(batch_size as usize);

    for _ in 0..batch_size {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let now = Utc::now();
        let next_retry = now + lock_chrono;

        let mut claim_filter = doc! {
            "$or": [
                {
                    "status": OUTBOX_STATUS_PENDING,
                    "next_retry_at": { "$lte": BsonDateTime::from_chrono(now) },
                },
                {
                    "status": OUTBOX_STATUS_PROCESSING,
                    "next_retry_at": { "$lte": BsonDateTime::from_chrono(now) },
                },
            ],
        };

        if !claimed_ids.is_empty() {
            claim_filter.insert("_id", doc! { "$nin": claimed_ids.clone() });
        }

        let claim_update = doc! {
            "$set": {
                "status": OUTBOX_STATUS_PROCESSING,
                "next_retry_at": BsonDateTime::from_chrono(next_retry),
            },
        };

        let db = db.clone();
        let session = session.clone();
        let options = options.clone();
        let claim = async move {
            let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
            match session {
                Some(s) => {
                    let mut guard = s.lock().await;
                    coll.find_one_and_update(claim_filter, claim_update)
                        .with_options(options)
                        .session(&mut *guard)
                        .await
                }
                None => {
                    coll.find_one_and_update(claim_filter, claim_update)
                        .with_options(options)
                        .await
                }
            }
            .map_err(AppError::from)
        };

        let result = match tokio::time::timeout(remaining, tokio::spawn(claim)).await {
            Ok(joined) => joined.map_err(super::task_terminated)??,
            Err(_) => break,
        };

        match result {
            Some(doc) => {
                claimed_ids.push(doc.id);
                claimed_items.push(EmailOutbox::from(doc));
            }
            None => break,
        }
    }

    Ok(claimed_items)
}

pub async fn mark_outbox_sent(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    id: Uuid,
    lease_deadline: DateTime<Utc>,
) -> Result<(), AppError> {
    let filter = doc! {
        "_id": bson::Uuid::from(id),
        "status": OUTBOX_STATUS_PROCESSING,
        "next_retry_at": BsonDateTime::from_chrono(lease_deadline),
    };
    let update = doc! {
        "$set": {
            "status": OUTBOX_STATUS_SENT,
            "sent_at": BsonDateTime::from_chrono(Utc::now()),
            "error_log": bson::Bson::Null,
        }
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.update_one(filter, update).session(s).await,
        None => coll.update_one(filter, update).await,
    }
    .map_err(AppError::from)?;

    if res.matched_count == 0 {
        tracing::warn!(outbox_id = %id, "mark_outbox_sent: lease expired or row missing");
    }

    Ok(())
}

pub async fn record_outbox_retry(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    id: Uuid,
    lease_deadline: DateTime<Utc>,
    retry_count: i32,
    next_retry_at: DateTime<Utc>,
    error_log: &str,
) -> Result<(), AppError> {
    let filter = doc! {
        "_id": bson::Uuid::from(id),
        "status": OUTBOX_STATUS_PROCESSING,
        "next_retry_at": BsonDateTime::from_chrono(lease_deadline),
    };
    let update = doc! {
        "$set": {
            "status": OUTBOX_STATUS_PENDING,
            "retry_count": retry_count,
            "next_retry_at": BsonDateTime::from_chrono(next_retry_at),
            "error_log": error_log,
        }
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.update_one(filter, update).session(s).await,
        None => coll.update_one(filter, update).await,
    }
    .map_err(AppError::from)?;

    if res.matched_count == 0 {
        tracing::warn!(outbox_id = %id, "record_outbox_retry: lease expired or row missing");
    }

    Ok(())
}

pub async fn mark_outbox_failed(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    id: Uuid,
    lease_deadline: DateTime<Utc>,
    error_log: &str,
) -> Result<(), AppError> {
    let filter = doc! {
        "_id": bson::Uuid::from(id),
        "status": OUTBOX_STATUS_PROCESSING,
        "next_retry_at": BsonDateTime::from_chrono(lease_deadline),
    };
    let update = doc! {
        "$set": {
            "status": OUTBOX_STATUS_FAILED,
            "failed_at": BsonDateTime::from_chrono(Utc::now()),
            "error_log": error_log,
        },
        "$inc": {
            "retry_count": 1,
        },
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.update_one(filter, update).session(s).await,
        None => coll.update_one(filter, update).await,
    }
    .map_err(AppError::from)?;

    if res.matched_count == 0 {
        tracing::warn!(outbox_id = %id, "mark_outbox_failed: lease expired or row missing");
    }

    Ok(())
}

pub async fn cleanup_sent_outbox(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    retention_duration: Duration,
) -> Result<u64, AppError> {
    let retention_chrono =
        chrono::Duration::from_std(retention_duration).unwrap_or(chrono::Duration::days(7));
    let cutoff = Utc::now() - retention_chrono;

    let filter = doc! {
        "status": OUTBOX_STATUS_SENT,
        "sent_at": { "$lte": BsonDateTime::from_chrono(cutoff) }
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.delete_many(filter).session(s).await,
        None => coll.delete_many(filter).await,
    }
    .map_err(AppError::from)?;

    Ok(res.deleted_count)
}

pub async fn cleanup_failed_outbox(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    retention_duration: Duration,
) -> Result<u64, AppError> {
    let retention_chrono =
        chrono::Duration::from_std(retention_duration).unwrap_or(chrono::Duration::days(7));
    let cutoff = Utc::now() - retention_chrono;

    let filter = doc! {
        "status": OUTBOX_STATUS_FAILED,
        "failed_at": { "$lt": BsonDateTime::from_chrono(cutoff) }
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.delete_many(filter).session(s).await,
        None => coll.delete_many(filter).await,
    }
    .map_err(AppError::from)?;

    Ok(res.deleted_count)
}

pub async fn recover_stale_processing(
    db: &Database,
    mut session: Option<&mut ClientSession>,
    _stale_duration: Duration,
) -> Result<u64, AppError> {
    let now = Utc::now();

    let filter = doc! {
        "status": OUTBOX_STATUS_PROCESSING,
        "next_retry_at": { "$lte": BsonDateTime::from_chrono(now) }
    };
    let update = doc! {
        "$set": {
            "status": OUTBOX_STATUS_PENDING,
        }
    };
    let coll = db.collection::<EmailOutboxDoc>(EMAIL_OUTBOX_COLLECTION);
    let res = match session.as_deref_mut() {
        Some(s) => coll.update_many(filter, update).session(s).await,
        None => coll.update_many(filter, update).await,
    }
    .map_err(AppError::from)?;

    Ok(res.modified_count)
}
