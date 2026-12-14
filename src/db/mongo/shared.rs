//! MongoDB implementation of [`SharedStateStore`](crate::db::SharedStateStore).

use std::time::Duration;

use bson::{Binary, DateTime as BsonDateTime, doc};
use chrono::{DateTime, Utc};
use mongodb::{
    Database,
    options::{FindOneAndUpdateOptions, FindOneOptions, ReturnDocument},
};
use serde::{Deserialize, Serialize};

use crate::{
    db::{
        mongo::{
            indexes::{
                CONSUMED_OAUTH_STATES_COLLECTION, RATE_LIMIT_CAPACITY_COLLECTION,
                RATE_LIMIT_WINDOWS_COLLECTION,
            },
            is_duplicate_key_error,
        },
        store::{
            DualRateHitOutcome, RateHitKind, RateHitOutcome, RateHitRejection, RateHitSpec,
            RateWindowEvaluation, SharedTestClock, evaluate_rate_window, rate_row_expires_at,
            remaining_cooldown_secs, test_clock_now,
        },
    },
    error::{AppError, DbError},
};

/// Window document keyed by the rate-limit key string as its `_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitWindowDoc {
    #[serde(rename = "_id")]
    pub key: String,
    pub attempts: Vec<BsonDateTime>,
    pub locked_until: Option<BsonDateTime>,
    pub expires_at: BsonDateTime,
    pub version: i64,
}

impl std::fmt::Debug for RateLimitWindowDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitWindowDoc")
            .field("key", &"[redacted]")
            .field("attempts", &self.attempts)
            .field("locked_until", &self.locked_until)
            .field("expires_at", &self.expires_at)
            .field("version", &self.version)
            .finish()
    }
}

/// Capacity document for `rate_limit_windows` admission. It is both the
/// authoritative row count and the admission mutex: a caller owns admission
/// while `owner` is set and `locked_until` is in the future. Serializing
/// admission here makes the cap exact: no caller can claim a slot that a
/// concurrent prune is about to erase, and no eviction can race a claim.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityCounterDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub count: i64,
    pub version: i64,
    #[serde(default)]
    pub locked_until: Option<BsonDateTime>,
    #[serde(default)]
    pub owner: Option<i64>,
}

/// Single-use OAuth state claim document.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedOAuthStateDoc {
    #[serde(rename = "_id", default = "bson::Uuid::new")]
    pub id: bson::Uuid,
    pub token_hash: Binary,
    pub expires_at: BsonDateTime,
}

impl std::fmt::Debug for ConsumedOAuthStateDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumedOAuthStateDoc")
            .field("id", &self.id)
            .field("token_hash", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

const MAX_WRITE_ATTEMPTS: u32 = 5;
const CAPACITY_COUNTER_ID: &str = "capacity";
// Admission mutex on the capacity document. A crashed holder is recovered by
// lease expiry; the count it left behind is repaired by the prune resync.
const ADMISSION_LOCK_LEASE: Duration = Duration::from_secs(30);
const ADMISSION_LOCK_RETRY: Duration = Duration::from_millis(5);
const ADMISSION_LOCK_ATTEMPTS: u32 = 2_000;

fn stored_state_error() -> AppError {
    AppError::Database(DbError::new("invalid stored shared state"))
}

fn contention_error() -> AppError {
    AppError::DatabaseUnavailable(DbError::new(
        "shared state version conflict: retry budget exhausted",
    ))
}

// BSON datetimes truncate to milliseconds; the contract never depends on
// sub-millisecond precision, so attempts and instants convert through it.
fn micros_to_bson(micros: i64) -> Result<BsonDateTime, AppError> {
    let dt = DateTime::from_timestamp_micros(micros).ok_or_else(stored_state_error)?;
    Ok(BsonDateTime::from_chrono(dt))
}

fn bson_to_micros(dt: BsonDateTime) -> i64 {
    // BSON datetimes are millisecond-precision, so this is exact.
    dt.to_chrono().timestamp_micros()
}

fn now_micros(now: DateTime<Utc>) -> i64 {
    now.timestamp_micros()
}

fn encode_attempts(attempts: &[i64]) -> Result<Vec<BsonDateTime>, AppError> {
    attempts
        .iter()
        .map(|&micros| micros_to_bson(micros))
        .collect()
}

fn decode_attempts(attempts: &[BsonDateTime]) -> Vec<i64> {
    attempts.iter().copied().map(bson_to_micros).collect()
}

fn encode_locked_until(locked_until: Option<i64>) -> Result<Option<BsonDateTime>, AppError> {
    locked_until.map(micros_to_bson).transpose()
}

fn hash_binary(token_hash: &[u8; 32]) -> Binary {
    Binary {
        subtype: bson::spec::BinarySubtype::Generic,
        bytes: token_hash.to_vec(),
    }
}

fn outcome(kind: RateHitKind, newly_inserted: bool) -> RateHitOutcome {
    match kind {
        RateHitKind::Admitted => RateHitOutcome::Admitted { newly_inserted },
        RateHitKind::Exceeded(secs) => RateHitOutcome::Exceeded {
            retry_after_secs: secs,
            newly_inserted,
        },
        RateHitKind::Lockout(secs) => RateHitOutcome::Lockout {
            retry_after_secs: secs,
            newly_inserted,
        },
    }
}

fn next_version(version: i64) -> Result<i64, AppError> {
    version.checked_add(1).ok_or_else(contention_error)
}

// Random generation as the initial version fences a pending write against a
// replacement window recreated under the same key after deletion (ABA).
fn new_generation() -> i64 {
    let bytes = bson::Uuid::new().bytes();
    let head: [u8; 8] = bytes[..8].try_into().unwrap_or([0; 8]);
    i64::from_be_bytes(head)
}

async fn find_window(db: &Database, key: &str) -> Result<Option<RateLimitWindowDoc>, AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    coll.find_one(doc! { "_id": key })
        .await
        .map_err(AppError::from)
}

fn sample_now(clock: &SharedTestClock) -> DateTime<Utc> {
    test_clock_now(clock).unwrap_or_else(Utc::now)
}

// Bootstrap only: a duplicate insert means a concurrent caller already
// seeded the counter from the physical row count, so this caller proceeds.
async fn ensure_capacity_counter(db: &Database) -> Result<(), AppError> {
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    let existing = coll
        .find_one(doc! { "_id": CAPACITY_COUNTER_ID })
        .await
        .map_err(AppError::from)?;
    if existing.is_some() {
        return Ok(());
    }
    let windows = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    let seed = windows
        .count_documents(doc! {})
        .await
        .map_err(AppError::from)?;
    let counter = CapacityCounterDoc {
        id: CAPACITY_COUNTER_ID.to_owned(),
        count: i64::try_from(seed).unwrap_or(i64::MAX),
        version: 0,
        locked_until: None,
        owner: None,
    };
    match coll.insert_one(&counter).await {
        Ok(_) => Ok(()),
        Err(err) if is_duplicate_key_error(&err) => Ok(()),
        Err(err) => Err(AppError::from(err)),
    }
}

async fn acquire_admission_lock(db: &Database) -> Result<i64, AppError> {
    ensure_capacity_counter(db).await?;
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    let owner = new_generation();
    let options = FindOneAndUpdateOptions::builder()
        .return_document(ReturnDocument::After)
        .build();
    for _ in 0..ADMISSION_LOCK_ATTEMPTS {
        // Real time, not the rate-window test clock: the lease must expire
        // for a crashed holder even when a test freezes evaluation time.
        let now = Utc::now();
        let now_bson = BsonDateTime::from_chrono(now);
        let lease = BsonDateTime::from_chrono(
            now + chrono::Duration::seconds(
                i64::try_from(ADMISSION_LOCK_LEASE.as_secs()).unwrap_or(i64::MAX),
            ),
        );
        let acquired = coll
            .find_one_and_update(
                doc! {
                    "_id": CAPACITY_COUNTER_ID,
                    "$or": [
                        { "locked_until": { "$eq": bson::Bson::Null } },
                        { "locked_until": { "$lte": now_bson } },
                    ],
                },
                doc! {
                    "$set": { "locked_until": lease, "owner": owner },
                    "$inc": { "version": 1 },
                },
            )
            .with_options(options.clone())
            .await
            .map_err(AppError::from)?;
        if acquired.is_some() {
            return Ok(owner);
        }
        tokio::time::sleep(ADMISSION_LOCK_RETRY).await;
    }
    Err(contention_error())
}

async fn release_admission_lock(db: &Database, owner: i64) -> Result<(), AppError> {
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    coll.update_one(
        doc! { "_id": CAPACITY_COUNTER_ID, "owner": owner },
        doc! {
            "$set": { "locked_until": bson::Bson::Null, "owner": bson::Bson::Null },
            "$inc": { "version": 1 },
        },
    )
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn capacity_count(db: &Database) -> Result<i64, AppError> {
    ensure_capacity_counter(db).await?;
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    let counter = coll
        .find_one(doc! { "_id": CAPACITY_COUNTER_ID })
        .await
        .map_err(AppError::from)?;
    Ok(counter.map(|c| c.count).unwrap_or(0))
}

async fn increment_capacity(db: &Database) -> Result<(), AppError> {
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    coll.update_one(
        doc! { "_id": CAPACITY_COUNTER_ID },
        doc! { "$inc": { "count": 1, "version": 1 } },
    )
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn decrement_capacity(db: &Database, deleted: u64) -> Result<(), AppError> {
    if deleted == 0 {
        return Ok(());
    }
    let amount = i64::try_from(deleted).unwrap_or(i64::MAX);
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    coll.update_one(
        doc! { "_id": CAPACITY_COUNTER_ID, "count": { "$gte": amount } },
        doc! { "$inc": { "count": -amount, "version": 1 } },
    )
    .await
    .map_err(AppError::from)?;
    Ok(())
}

// Runs only under the admission lock, so no claim can be in flight while the
// physical count is read: the resync is exact and corrects drift in either
// direction (a crash between a row write and its counter update). With the
// windows TTL index gone, the only deletions are code-driven, so this is the
// sole repair path and it is a crash-gap repair, not a hot-path race.
async fn resync_capacity_counter(db: &Database) -> Result<(), AppError> {
    ensure_capacity_counter(db).await?;
    let coll = db.collection::<CapacityCounterDoc>(RATE_LIMIT_CAPACITY_COLLECTION);
    let windows = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    for _ in 0..MAX_WRITE_ATTEMPTS {
        let Some(counter) = coll
            .find_one(doc! { "_id": CAPACITY_COUNTER_ID })
            .await
            .map_err(AppError::from)?
        else {
            ensure_capacity_counter(db).await?;
            return Ok(());
        };
        let physical = windows
            .count_documents(doc! {})
            .await
            .map_err(AppError::from)?;
        let physical_count = i64::try_from(physical).unwrap_or(i64::MAX);
        if counter.count == physical_count {
            return Ok(());
        }
        let res = coll
            .update_one(
                doc! {
                    "_id": CAPACITY_COUNTER_ID,
                    "version": counter.version,
                    "count": counter.count,
                },
                doc! {
                    "$set": { "count": physical_count },
                    "$inc": { "version": 1 },
                },
            )
            .await
            .map_err(AppError::from)?;
        if res.matched_count == 1 {
            return Ok(());
        }
    }
    Err(contention_error())
}

async fn find_evictable_window(
    db: &Database,
    excluded_keys: &[&str],
) -> Result<Option<RateLimitWindowDoc>, AppError> {
    let windows = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    let options = FindOneOptions::builder()
        .sort(doc! { "expires_at": 1, "_id": 1 })
        .build();
    windows
        .find_one(doc! {
            "locked_until": { "$eq": bson::Bson::Null },
            "_id": { "$nin": excluded_keys },
        })
        .with_options(options)
        .await
        .map_err(AppError::from)
}

async fn count_evictable_windows(db: &Database, excluded_keys: &[&str]) -> Result<u64, AppError> {
    let windows = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    windows
        .count_documents(doc! {
            "locked_until": { "$eq": bson::Bson::Null },
            "_id": { "$nin": excluded_keys },
        })
        .await
        .map_err(AppError::from)
}

// Evicts one unlocked window (soonest expiry first) while holding admission.
// Returns false when nothing is evictable.
async fn evict_one_window(db: &Database, excluded_keys: &[&str]) -> Result<bool, AppError> {
    let windows = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    let mut fence_misses: u32 = 0;
    loop {
        let Some(candidate) = find_evictable_window(db, excluded_keys).await? else {
            return Ok(false);
        };
        let res = windows
            .delete_one(doc! {
                "_id": candidate.key.as_str(),
                "version": candidate.version,
                "locked_until": { "$eq": bson::Bson::Null },
            })
            .await
            .map_err(AppError::from)?;
        if res.deleted_count == 1 {
            decrement_capacity(db, 1).await?;
            return Ok(true);
        }
        fence_misses += 1;
        if fence_misses >= MAX_WRITE_ATTEMPTS {
            return Err(contention_error());
        }
    }
}

// After a successful admission, evicts unlocked rows until the counter is back
// at the cap. Capacity was pre-checked, so a miss here is only a concurrent
// lock on a candidate; retry, and give up (logged) rather than spin forever.
async fn evict_to_capacity(
    db: &Database,
    max_entries: usize,
    excluded_keys: &[&str],
) -> Result<(), AppError> {
    let cap = i64::try_from(max_entries).unwrap_or(i64::MAX);
    loop {
        let count = capacity_count(db).await?;
        if count <= cap {
            return Ok(());
        }
        if !evict_one_window(db, excluded_keys).await? {
            tracing::warn!(
                count,
                cap,
                "admission succeeded but no unlocked window remained to evict; \
                 the temporary overshoot clears when a window expires"
            );
            return Ok(());
        }
    }
}

enum NewWindowInsert {
    Inserted(i64),
    Duplicate,
}

async fn insert_new_window(
    db: &Database,
    key: &str,
    eval: &RateWindowEvaluation,
) -> Result<NewWindowInsert, AppError> {
    let generation = new_generation();
    let new_doc = RateLimitWindowDoc {
        key: key.to_owned(),
        attempts: encode_attempts(&eval.attempts)?,
        locked_until: encode_locked_until(eval.locked_until)?,
        expires_at: micros_to_bson(eval.expires_at)?,
        version: generation,
    };
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    match coll.insert_one(&new_doc).await {
        Ok(_) => Ok(NewWindowInsert::Inserted(generation)),
        Err(err) if is_duplicate_key_error(&err) => Ok(NewWindowInsert::Duplicate),
        Err(err) => Err(AppError::from(err)),
    }
}

async fn delete_expired_windows(
    db: &Database,
    now: DateTime<Utc>,
    excluded_keys: &[&str],
) -> Result<u64, AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    let filter = if excluded_keys.is_empty() {
        doc! { "expires_at": { "$lte": BsonDateTime::from_chrono(now) } }
    } else {
        doc! {
            "expires_at": { "$lte": BsonDateTime::from_chrono(now) },
            "_id": { "$nin": excluded_keys },
        }
    };
    let res = coll.delete_many(filter).await.map_err(AppError::from)?;
    decrement_capacity(db, res.deleted_count).await?;
    Ok(res.deleted_count)
}

fn rejection_of(kind: RateHitKind) -> Option<RateHitRejection> {
    match kind {
        RateHitKind::Admitted => None,
        RateHitKind::Exceeded(secs) => Some(RateHitRejection::Exceeded(secs)),
        RateHitKind::Lockout(secs) => Some(RateHitRejection::Lockout(secs)),
    }
}

/// Internal record of one admitted dual charge, for conditional rollback.
/// Never crosses the trait boundary.
struct DualChargeReceipt {
    pre_charge: Option<RateLimitWindowDoc>,
    post_version: i64,
    inserted_slot: bool,
}

enum DualCharge {
    Admitted(DualChargeReceipt),
    Rejected(RateHitRejection),
}

async fn rollback_charge(
    db: &Database,
    key: &str,
    receipt: &DualChargeReceipt,
) -> Result<(), AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    match &receipt.pre_charge {
        None => {
            let res = coll
                .delete_one(doc! { "_id": key, "version": receipt.post_version })
                .await
                .map_err(AppError::from)?;
            if res.deleted_count == 1 && receipt.inserted_slot {
                decrement_capacity(db, 1).await?;
            }
        }
        Some(pre_charge) => {
            let Some(version) = receipt.post_version.checked_add(1) else {
                return Ok(());
            };
            coll.update_one(
                doc! { "_id": key, "version": receipt.post_version },
                doc! {
                    "$set": {
                        "attempts": pre_charge.attempts.clone(),
                        "locked_until": pre_charge.locked_until,
                        "expires_at": pre_charge.expires_at,
                        "version": version,
                    }
                },
            )
            .await
            .map_err(AppError::from)?;
        }
    }
    Ok(())
}

/// Charges one key while admission is held. A new key inserts its row and
/// increments the counter; an existing key is CAS-updated. Capacity and
/// eviction are the caller's concern, so this never evicts.
async fn charge_key_locked(
    db: &Database,
    clock: &SharedTestClock,
    key: &str,
    spec: RateHitSpec,
) -> Result<DualCharge, AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    for _ in 0..MAX_WRITE_ATTEMPTS {
        match find_window(db, key).await? {
            Some(existing) => {
                let now_us = now_micros(sample_now(clock));
                let stored_attempts = decode_attempts(&existing.attempts);
                let stored_locked = existing.locked_until.map(bson_to_micros);
                let eval = evaluate_rate_window(
                    &stored_attempts,
                    stored_locked,
                    now_us,
                    spec.window,
                    spec.max_attempts,
                    spec.cooldown,
                );
                if let Some(rejection) = rejection_of(eval.kind) {
                    persist_rejection_lockout(db, key, Some(&existing), &eval).await?;
                    return Ok(DualCharge::Rejected(rejection));
                }
                let post_version = next_version(existing.version)?;
                let update = doc! {
                    "$set": {
                        "attempts": encode_attempts(&eval.attempts)?,
                        "locked_until": encode_locked_until(eval.locked_until)?,
                        "expires_at": micros_to_bson(eval.expires_at)?,
                        "version": post_version,
                    }
                };
                let res = coll
                    .update_one(doc! { "_id": key, "version": existing.version }, update)
                    .await
                    .map_err(AppError::from)?;
                if res.matched_count == 1 {
                    return Ok(DualCharge::Admitted(DualChargeReceipt {
                        pre_charge: Some(existing),
                        post_version,
                        inserted_slot: false,
                    }));
                }
            }
            None => {
                let now_us = now_micros(sample_now(clock));
                let eval = evaluate_rate_window(
                    &[],
                    None,
                    now_us,
                    spec.window,
                    spec.max_attempts,
                    spec.cooldown,
                );
                if let Some(rejection) = rejection_of(eval.kind) {
                    return Ok(DualCharge::Rejected(rejection));
                }
                match insert_new_window(db, key, &eval).await? {
                    NewWindowInsert::Inserted(generation) => {
                        if let Err(err) = increment_capacity(db).await {
                            // Do not leave a row the counter does not know
                            // about; best-effort fenced cleanup.
                            if let Err(cleanup) = coll
                                .delete_one(doc! { "_id": key, "version": generation })
                                .await
                            {
                                tracing::warn!(
                                    error = %cleanup,
                                    "failed to remove an uncounted rate window after a counter error"
                                );
                            }
                            return Err(err);
                        }
                        return Ok(DualCharge::Admitted(DualChargeReceipt {
                            pre_charge: None,
                            post_version: generation,
                            inserted_slot: true,
                        }));
                    }
                    // Another caller inserted between the read and the write;
                    // re-read and charge it as existing.
                    NewWindowInsert::Duplicate => {}
                }
            }
        }
    }
    Err(contention_error())
}

fn preview_evaluation(
    existing: Option<&RateLimitWindowDoc>,
    spec: RateHitSpec,
    now_us: i64,
) -> RateWindowEvaluation {
    let (attempts, locked) = match existing {
        Some(row) => (
            decode_attempts(&row.attempts),
            row.locked_until.map(bson_to_micros),
        ),
        None => (Vec::new(), None),
    };
    evaluate_rate_window(
        &attempts,
        locked,
        now_us,
        spec.window,
        spec.max_attempts,
        spec.cooldown,
    )
}

/// A rejection appends no attempt, but a lockout it computed must survive
/// so the advertised retry-after is readable via `remaining_cooldown`.
/// Fenced on the read version: a concurrent writer keeps its own state.
async fn persist_rejection_lockout(
    db: &Database,
    key: &str,
    existing: Option<&RateLimitWindowDoc>,
    eval: &RateWindowEvaluation,
) -> Result<(), AppError> {
    let Some(existing) = existing else {
        return Ok(());
    };
    if !matches!(eval.kind, RateHitKind::Lockout(_))
        || eval.locked_until == existing.locked_until.map(bson_to_micros)
    {
        return Ok(());
    }
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    coll.update_one(
        doc! { "_id": key, "version": existing.version },
        doc! {
            "$set": {
                "attempts": encode_attempts(&eval.attempts)?,
                "locked_until": encode_locked_until(eval.locked_until)?,
                "expires_at": micros_to_bson(eval.expires_at)?,
                "version": next_version(existing.version)?,
            }
        },
    )
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn rollback_first_charge_logged(db: &Database, key: &str, receipt: &DualChargeReceipt) {
    if let Err(err) = rollback_charge(db, key, receipt).await {
        tracing::warn!(
            error = %err,
            "dual admission rollback failed; the rejected charge may persist until expiry"
        );
    }
}

pub async fn record_rate_hits_dual(
    db: &Database,
    clock: &SharedTestClock,
    first_key: &str,
    first: RateHitSpec,
    second_key: &str,
    second: RateHitSpec,
    max_entries: usize,
) -> Result<DualRateHitOutcome, AppError> {
    let excluded_keys = [first_key, second_key];
    let equal_keys = first_key == second_key;

    let lock_owner = acquire_admission_lock(db).await?;
    let result = async {
        let now = sample_now(clock);
        let now_us = now_micros(now);
        delete_expired_windows(db, now, &excluded_keys).await?;

        let first_row = find_window(db, first_key).await?;
        let second_row = if equal_keys {
            None
        } else {
            find_window(db, second_key).await?
        };
        let eval_first = preview_evaluation(first_row.as_ref(), first, now_us);
        if let Some(rejection) = rejection_of(eval_first.kind) {
            persist_rejection_lockout(db, first_key, first_row.as_ref(), &eval_first).await?;
            return Ok(DualRateHitOutcome::FirstRejected(rejection));
        }
        if !equal_keys {
            let eval_second = preview_evaluation(second_row.as_ref(), second, now_us);
            if let Some(rejection) = rejection_of(eval_second.kind) {
                persist_rejection_lockout(db, second_key, second_row.as_ref(), &eval_second)
                    .await?;
                return Ok(DualRateHitOutcome::SecondRejected(rejection));
            }
        }

        let first_new = first_row.is_none();
        let second_new = !equal_keys && second_row.is_none();
        let needed = (first_new as i64) + (second_new as i64);
        let cap = i64::try_from(max_entries).unwrap_or(i64::MAX);
        if needed > 0 {
            let count = capacity_count(db).await?;
            let to_evict = (count + needed - cap).max(0);
            if to_evict > 0 {
                let available = i64::try_from(count_evictable_windows(db, &excluded_keys).await?)
                    .unwrap_or(i64::MAX);
                if available < to_evict {
                    // Attribute the refusal exactly like the old claim order:
                    // the second key loses only when the first alone would fit.
                    let both_new = first_new && second_new;
                    let first_to_evict = (count + 1 - cap).max(0);
                    let first_fits = available >= first_to_evict;
                    return Ok(if !both_new {
                        if first_new {
                            DualRateHitOutcome::FirstRejected(RateHitRejection::CapacityExhausted)
                        } else {
                            DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
                        }
                    } else if first_fits {
                        DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
                    } else {
                        DualRateHitOutcome::FirstRejected(RateHitRejection::CapacityExhausted)
                    });
                }
            }
        }

        // Charge both before evicting anything: a rejected dual must leave
        // every unrelated window untouched, so eviction happens only after
        // both charges admit (eviction-on-success).
        let first_receipt = match charge_key_locked(db, clock, first_key, first).await? {
            DualCharge::Admitted(receipt) => receipt,
            DualCharge::Rejected(rejection) => {
                return Ok(DualRateHitOutcome::FirstRejected(rejection));
            }
        };
        if equal_keys {
            evict_to_capacity(db, max_entries, &excluded_keys).await?;
            return Ok(DualRateHitOutcome::Admitted);
        }
        match charge_key_locked(db, clock, second_key, second).await {
            Ok(DualCharge::Admitted(_)) => {}
            Ok(DualCharge::Rejected(rejection)) => {
                // Version-fenced rollback: a concurrent writer that already
                // bumped the row keeps its charge, so this never erases
                // another replica's hit or lockout. If the rollback itself
                // errors (store failure), the rejected dual's first charge
                // can persist until its window expires; that crash-window
                // residual is accepted (closing it needs a transaction or a
                // pending-state protocol, both ruled out). Log it, never
                // discard it silently.
                rollback_first_charge_logged(db, first_key, &first_receipt).await;
                return Ok(DualRateHitOutcome::SecondRejected(rejection));
            }
            Err(err) => {
                // The second charge failed at the store level: compensate the
                // first charge exactly as for a rejection, then surface it.
                rollback_first_charge_logged(db, first_key, &first_receipt).await;
                return Err(err);
            }
        }
        evict_to_capacity(db, max_entries, &excluded_keys).await?;
        Ok(DualRateHitOutcome::Admitted)
    }
    .await;
    if let Err(err) = release_admission_lock(db, lock_owner).await {
        tracing::warn!(error = %err, "admission lock release failed; lease will expire");
    }
    result
}

pub async fn record_rate_hit(
    db: &Database,
    clock: &SharedTestClock,
    key: &str,
    window: Duration,
    max_attempts: u32,
    cooldown: Option<Duration>,
    max_entries: usize,
) -> Result<RateHitOutcome, AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);

    for _ in 0..MAX_WRITE_ATTEMPTS {
        match find_window(db, key).await? {
            Some(existing) => {
                let now_us = now_micros(sample_now(clock));
                let stored_attempts = decode_attempts(&existing.attempts);
                let stored_locked = existing.locked_until.map(bson_to_micros);
                let eval = evaluate_rate_window(
                    &stored_attempts,
                    stored_locked,
                    now_us,
                    window,
                    max_attempts,
                    cooldown,
                );
                let eval_outcome = outcome(eval.kind, false);
                let update = doc! {
                    "$set": {
                        "attempts": encode_attempts(&eval.attempts)?,
                        "locked_until": encode_locked_until(eval.locked_until)?,
                        "expires_at": micros_to_bson(eval.expires_at)?,
                        "version": next_version(existing.version)?,
                    }
                };
                let filter = doc! { "_id": key, "version": existing.version };
                let res = coll
                    .update_one(filter, update)
                    .await
                    .map_err(AppError::from)?;
                if res.matched_count == 1 {
                    return Ok(eval_outcome);
                }
                // Version miss: another writer won; re-read and retry.
            }
            None => {
                if max_entries == 0 {
                    return Ok(RateHitOutcome::CapacityExhausted);
                }
                // Admission is serialized on the capacity document: the
                // counter cannot move under this caller, so the cap check,
                // eviction and insert are one exact step.
                let lock_owner = acquire_admission_lock(db).await?;
                let result = admit_new_key_locked(
                    db,
                    clock,
                    key,
                    window,
                    max_attempts,
                    cooldown,
                    max_entries,
                )
                .await;
                if let Err(err) = release_admission_lock(db, lock_owner).await {
                    tracing::warn!(
                        error = %err,
                        "admission lock release failed; lease will expire"
                    );
                }
                return result;
            }
        }
    }

    Err(contention_error())
}

// Runs under the admission lock. Re-reads the key first because another
// admission may have inserted it while this caller waited for the lock.
async fn admit_new_key_locked(
    db: &Database,
    clock: &SharedTestClock,
    key: &str,
    window: Duration,
    max_attempts: u32,
    cooldown: Option<Duration>,
    max_entries: usize,
) -> Result<RateHitOutcome, AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
    for _ in 0..MAX_WRITE_ATTEMPTS {
        if let Some(existing) = find_window(db, key).await? {
            let now_us = now_micros(sample_now(clock));
            let stored_attempts = decode_attempts(&existing.attempts);
            let stored_locked = existing.locked_until.map(bson_to_micros);
            let eval = evaluate_rate_window(
                &stored_attempts,
                stored_locked,
                now_us,
                window,
                max_attempts,
                cooldown,
            );
            let eval_outcome = outcome(eval.kind, false);
            let update = doc! {
                "$set": {
                    "attempts": encode_attempts(&eval.attempts)?,
                    "locked_until": encode_locked_until(eval.locked_until)?,
                    "expires_at": micros_to_bson(eval.expires_at)?,
                    "version": next_version(existing.version)?,
                }
            };
            let res = coll
                .update_one(doc! { "_id": key, "version": existing.version }, update)
                .await
                .map_err(AppError::from)?;
            if res.matched_count == 1 {
                return Ok(eval_outcome);
            }
            continue;
        }

        let now = sample_now(clock);
        let now_us = now_micros(now);
        delete_expired_windows(db, now, &[]).await?;
        if max_entries == 0 {
            return Ok(RateHitOutcome::CapacityExhausted);
        }
        let cap = i64::try_from(max_entries).unwrap_or(i64::MAX);
        let count = capacity_count(db).await?;
        if count + 1 > cap {
            let available =
                i64::try_from(count_evictable_windows(db, &[key]).await?).unwrap_or(i64::MAX);
            if available < count + 1 - cap {
                return Ok(RateHitOutcome::CapacityExhausted);
            }
        }

        let eval = evaluate_rate_window(&[], None, now_us, window, max_attempts, cooldown);
        let eval_outcome = outcome(eval.kind, true);
        match insert_new_window(db, key, &eval).await? {
            NewWindowInsert::Inserted(_) => {
                increment_capacity(db).await?;
                // Evict only after the replacement exists, so a failed insert
                // can never leave an evicted victim with no replacement.
                evict_to_capacity(db, max_entries, &[key]).await?;
                return Ok(eval_outcome);
            }
            NewWindowInsert::Duplicate => {}
        }
    }
    Err(contention_error())
}

pub async fn pop_rate_attempt(
    db: &Database,
    clock: &SharedTestClock,
    key: &str,
    window: Duration,
) -> Result<(), AppError> {
    let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);

    for _ in 0..MAX_WRITE_ATTEMPTS {
        let Some(existing) = find_window(db, key).await? else {
            return Ok(());
        };
        let mut attempts = decode_attempts(&existing.attempts);
        attempts.pop();
        let locked_until = existing.locked_until.map(bson_to_micros);
        let expires_at = rate_row_expires_at(
            &attempts,
            locked_until,
            now_micros(sample_now(clock)),
            window,
        );
        let update = doc! {
            "$set": {
                "attempts": encode_attempts(&attempts)?,
                "expires_at": micros_to_bson(expires_at)?,
                "version": next_version(existing.version)?,
            }
        };
        let filter = doc! { "_id": key, "version": existing.version };
        let res = coll
            .update_one(filter, update)
            .await
            .map_err(AppError::from)?;
        if res.matched_count == 1 {
            return Ok(());
        }
        // Version miss: another writer won; re-read and retry.
    }

    Err(contention_error())
}

pub async fn reset_rate_key(db: &Database, key: &str) -> Result<(), AppError> {
    let lock_owner = acquire_admission_lock(db).await?;
    let result = async {
        let coll = db.collection::<RateLimitWindowDoc>(RATE_LIMIT_WINDOWS_COLLECTION);
        // A timed-out caller keeps this running past its budget, so a blind
        // delete could erase attempts recorded after the reset began. Fence on
        // the version read here: a newer attempt bumps it and the delete misses.
        let Some(existing) = find_window(db, key).await? else {
            return Ok(());
        };
        let res = coll
            .delete_one(doc! { "_id": key, "version": existing.version })
            .await
            .map_err(AppError::from)?;
        if res.deleted_count == 1 {
            decrement_capacity(db, 1).await?;
        }
        Ok(())
    }
    .await;
    if let Err(err) = release_admission_lock(db, lock_owner).await {
        tracing::warn!(error = %err, "admission lock release failed; lease will expire");
    }
    result
}

pub async fn remaining_cooldown(
    db: &Database,
    clock: &SharedTestClock,
    key: &str,
) -> Result<Option<u64>, AppError> {
    let Some(existing) = find_window(db, key).await? else {
        return Ok(None);
    };
    let locked_until = existing.locked_until.map(bson_to_micros);
    Ok(remaining_cooldown_secs(
        locked_until,
        now_micros(sample_now(clock)),
    ))
}

pub async fn prune_expired(db: &Database, clock: &SharedTestClock) -> Result<u64, AppError> {
    let lock_owner = acquire_admission_lock(db).await?;
    let result = async {
        let now = sample_now(clock);
        let windows = delete_expired_windows(db, now, &[]).await?;
        let coll = db.collection::<ConsumedOAuthStateDoc>(CONSUMED_OAUTH_STATES_COLLECTION);
        let res = coll
            .delete_many(doc! { "expires_at": { "$lte": BsonDateTime::from_chrono(now) } })
            .await
            .map_err(AppError::from)?;
        // Repair any counter drift left by a crash between a row write and
        // its counter update; exact because admission is held here.
        resync_capacity_counter(db).await?;
        Ok(windows + res.deleted_count)
    }
    .await;
    if let Err(err) = release_admission_lock(db, lock_owner).await {
        tracing::warn!(error = %err, "admission lock release failed; lease will expire");
    }
    result
}

pub async fn claim_oauth_state(
    db: &Database,
    token_hash: [u8; 32],
    expires_at: DateTime<Utc>,
) -> Result<bool, AppError> {
    if expires_at <= Utc::now() {
        return Ok(false);
    }
    let coll = db.collection::<ConsumedOAuthStateDoc>(CONSUMED_OAUTH_STATES_COLLECTION);
    let new_doc = ConsumedOAuthStateDoc {
        id: bson::Uuid::new(),
        token_hash: hash_binary(&token_hash),
        expires_at: BsonDateTime::from_chrono(expires_at),
    };
    match coll.insert_one(&new_doc).await {
        Ok(_) => return Ok(true),
        Err(err) if is_duplicate_key_error(&err) => {}
        Err(err) => return Err(AppError::from(err)),
    }

    // Duplicate: refresh only an expired claim, atomically fenced on the
    // stored expiry, so exactly one concurrent caller can win the refresh.
    if expires_at <= Utc::now() {
        return Ok(false);
    }
    let filter = doc! {
        "token_hash": hash_binary(&token_hash),
        "expires_at": { "$lte": BsonDateTime::from_chrono(Utc::now()) },
    };
    let update = doc! {
        "$set": { "expires_at": BsonDateTime::from_chrono(expires_at) }
    };
    let res = coll
        .update_one(filter, update)
        .await
        .map_err(AppError::from)?;
    if res.matched_count == 1 {
        return Ok(true);
    }

    // The expired document may have been pruned between the failed insert
    // and the refresh; retry the insert once in that case only.
    let existing = coll
        .find_one(doc! { "token_hash": hash_binary(&token_hash) })
        .await
        .map_err(AppError::from)?;
    if existing.is_some() || expires_at <= Utc::now() {
        return Ok(false);
    }
    match coll.insert_one(&new_doc).await {
        Ok(_) => Ok(true),
        Err(err) if is_duplicate_key_error(&err) => Ok(false),
        Err(err) => Err(AppError::from(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bson_datetimes_truncate_attempts_to_milliseconds() {
        let micros = 1_700_000_000_123_456;
        let stored = micros_to_bson(micros).unwrap();
        assert_eq!(bson_to_micros(stored), 1_700_000_000_123_000);
    }

    #[test]
    fn attempts_round_trip_at_millisecond_precision() {
        let attempts = vec![1_700_000_000_123_000, 1_700_000_005_000_000];
        let encoded = encode_attempts(&attempts).unwrap();
        assert_eq!(decode_attempts(&encoded), attempts);
    }

    #[test]
    fn window_doc_is_keyed_by_key_string_with_version_zero() {
        let doc = RateLimitWindowDoc {
            key: "login:alice@example.com".to_owned(),
            attempts: encode_attempts(&[1_700_000_000_000_000]).unwrap(),
            locked_until: None,
            expires_at: micros_to_bson(1_700_000_060_000_000).unwrap(),
            version: 0,
        };
        let bson_doc = bson::to_document(&doc).unwrap();
        assert_eq!(bson_doc.get_str("_id").unwrap(), "login:alice@example.com");
        assert!(!bson_doc.contains_key("key"));
        assert_eq!(bson_doc.get_i64("version").unwrap(), 0);
        let roundtrip: RateLimitWindowDoc = bson::from_document(bson_doc).unwrap();
        assert_eq!(roundtrip, doc);
    }

    #[test]
    fn new_generations_differ_from_each_other_and_zero() {
        assert_ne!(new_generation(), new_generation());
        assert_ne!(new_generation(), 0);
    }

    #[test]
    fn claim_doc_binary_hash_round_trips_and_debug_redacts() {
        let doc = ConsumedOAuthStateDoc {
            id: bson::Uuid::new(),
            token_hash: hash_binary(&[7u8; 32]),
            expires_at: micros_to_bson(1_700_000_060_000_000).unwrap(),
        };
        assert_eq!(doc.token_hash.subtype, bson::spec::BinarySubtype::Generic);
        assert_eq!(doc.token_hash.bytes, [7u8; 32].to_vec());
        let debug = format!("{doc:?}");
        assert!(debug.contains("[redacted]"), "{debug}");
        let bson_doc = bson::to_document(&doc).unwrap();
        let roundtrip: ConsumedOAuthStateDoc = bson::from_document(bson_doc).unwrap();
        assert_eq!(roundtrip, doc);
    }
}
