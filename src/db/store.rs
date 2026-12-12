use std::{sync::Arc, time::Duration};

#[cfg(any(test, feature = "test-utils"))]
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[cfg(any(test, feature = "test-utils"))]
use crate::error::DbError;

use crate::{
    db::models::{
        EmailOutbox, OAuthAccount, PasswordResetToken, Session, TotpSecret, TwoFactorToken, User,
        VerificationToken,
    },
    error::AppError,
};

/// Storage operations on user accounts and authentication credentials.
#[async_trait]
pub trait UserStore: Send + Sync {
    async fn create_user(&self, email: &str, password_hash: &str) -> Result<User, AppError>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, AppError>;
    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, AppError>;
    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), AppError>;
    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError>;
    async fn delete_user(&self, user_id: Uuid) -> Result<bool, AppError>;
}

/// Storage operations on user sessions and tokens.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        session_type: &str,
        csrf_token: Option<&str>,
        absolute_expires_at: DateTime<Utc>,
    ) -> Result<Session, AppError>;
    async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Session>, AppError>;
    async fn touch_session(
        &self,
        session_id: Uuid,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError>;
    async fn rotate_session(
        &self,
        session_id: Uuid,
        new_token_hash: &str,
        new_csrf_token: Option<&str>,
        last_active_at: DateTime<Utc>,
    ) -> Result<(), AppError>;
    async fn delete_session(&self, session_id: Uuid) -> Result<(), AppError>;
    async fn delete_by_token_hash(&self, token_hash: &str) -> Result<bool, AppError>;
    async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn list_user_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, AppError>;
    async fn delete_expired_sessions(&self) -> Result<u64, AppError>;
}

/// Storage operations for single-use email verification and password reset tokens.
#[async_trait]
pub trait TokenStore: Send + Sync {
    async fn create_verification_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationToken, AppError>;
    async fn consume_verification_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<VerificationToken>, AppError>;
    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<PasswordResetToken, AppError>;
    async fn consume_password_reset_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<PasswordResetToken>, AppError>;
    async fn delete_user_password_reset_tokens(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn delete_verification_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn delete_expired_verification_tokens(&self) -> Result<u64, AppError>;
}

/// Storage operations for transactional email outbox records.
#[async_trait]
pub trait OutboxStore: Send + Sync {
    async fn insert_outbox(
        &self,
        recipient: &str,
        email_type: &str,
        payload: serde_json::Value,
    ) -> Result<EmailOutbox, AppError>;
    async fn claim_pending_outbox(
        &self,
        batch_size: u32,
        lock_duration: Duration,
    ) -> Result<Vec<EmailOutbox>, AppError>;
    async fn mark_outbox_sent(&self, id: Uuid) -> Result<(), AppError>;
    async fn record_outbox_retry(
        &self,
        id: Uuid,
        retry_count: i32,
        next_retry_at: DateTime<Utc>,
        error_log: &str,
    ) -> Result<(), AppError>;
    async fn mark_outbox_failed(&self, id: Uuid, error_log: &str) -> Result<(), AppError>;
    async fn cleanup_sent_outbox(&self, retention_duration: Duration) -> Result<u64, AppError>;
    async fn cleanup_failed_outbox(&self, retention_duration: Duration) -> Result<u64, AppError>;
    async fn recover_stale_processing(&self, stale_duration: Duration) -> Result<u64, AppError>;
}

/// Storage operations for federated OAuth accounts linked to users.
#[async_trait]
pub trait OAuthStore: Send + Sync {
    async fn get_account(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, AppError>;
    async fn list_accounts_for_user(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError>;
    async fn link_account(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
        email: &str,
    ) -> Result<OAuthAccount, AppError>;
    async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<bool, AppError>;
}

/// Storage operations for TOTP two-factor authentication enrollments, codes, and challenges.
#[async_trait]
pub trait TotpStore: Send + Sync {
    async fn get_secret(&self, user_id: Uuid) -> Result<Option<TotpSecret>, AppError>;
    async fn upsert_secret(
        &self,
        user_id: Uuid,
        encrypted_secret: &[u8],
        backup_codes: serde_json::Value,
    ) -> Result<TotpSecret, AppError>;
    async fn enable_totp(&self, user_id: Uuid) -> Result<bool, AppError>;
    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, AppError>;
    async fn record_used_code(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError>;
    async fn is_code_used(&self, user_id: Uuid, code_hash: &[u8]) -> Result<bool, AppError>;
    async fn create_two_factor_token(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        credential_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<TwoFactorToken, AppError>;
    async fn consume_two_factor_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<TwoFactorToken>, AppError>;
    async fn delete_two_factor_tokens_for_user(&self, user_id: Uuid) -> Result<u64, AppError>;
    async fn prune_expired_two_factor_tokens(&self) -> Result<u64, AppError>;
    async fn prune_used_codes(&self, max_age: Duration) -> Result<u64, AppError>;
}

/// Transaction boundary granting sub-store access within an isolated atomic transaction.
#[async_trait]
pub trait StoreTx: Send + Sync {
    fn users(&mut self) -> &mut dyn UserStore;
    fn sessions(&mut self) -> &mut dyn SessionStore;
    fn tokens(&mut self) -> &mut dyn TokenStore;
    fn outbox(&mut self) -> &mut dyn OutboxStore;
    fn oauth(&mut self) -> &mut dyn OAuthStore;
    fn totp(&mut self) -> &mut dyn TotpStore;
    async fn commit(self: Box<Self>) -> Result<(), AppError>;
    async fn rollback(self: Box<Self>) -> Result<(), AppError>;
}

/// Root database storage handle providing access to domain sub-stores and transaction demarcation.
#[async_trait]
pub trait DatabaseStore: Send + Sync + std::fmt::Debug {
    fn backend(&self) -> crate::config::DatabaseBackend;
    fn users(&self) -> &dyn UserStore;
    fn sessions(&self) -> &dyn SessionStore;
    fn tokens(&self) -> &dyn TokenStore;
    fn outbox(&self) -> &dyn OutboxStore;
    fn oauth(&self) -> &dyn OAuthStore;
    fn totp(&self) -> &dyn TotpStore;
    fn shared_state_store(&self) -> Arc<dyn SharedStateStore>;
    async fn begin(&self) -> Result<Box<dyn StoreTx>, AppError>;
    async fn ping(&self) -> Result<(), AppError>;
}

/// Outcome of [`SharedStateStore::record_rate_hit`].
///
/// `Exceeded` and `Lockout` carry whole retry-after seconds (minimum 1,
/// ceiling-rounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateHitOutcome {
    /// Attempt recorded and admitted.
    Admitted {
        /// Whether this call newly inserted the key row.
        newly_inserted: bool,
    },
    /// Attempt limit reached for the sliding window; no attempt recorded.
    Exceeded {
        /// Seconds until the oldest attempt leaves the window (minimum 1).
        retry_after_secs: u64,
        /// Whether this call newly inserted the key row.
        newly_inserted: bool,
    },
    /// Key is locked out; no attempt recorded.
    Lockout {
        /// Seconds until the lockout ends (minimum 1).
        retry_after_secs: u64,
        /// Whether this call newly inserted the key row.
        newly_inserted: bool,
    },
    /// New key rejected because no evictable row exists at capacity
    /// (every row is locked, or `max_entries == 0`); nothing recorded.
    CapacityExhausted,
}

/// Per-key parameters for one charge in a dual-key recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateHitSpec {
    /// Sliding window for the key's attempts.
    pub window: Duration,
    /// Maximum admitted attempts per window for the key.
    pub max_attempts: u32,
    /// Cooldown applied when the key trips its limit, if any.
    pub cooldown: Option<Duration>,
}

/// Rejection of one key in a dual-key recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateHitRejection {
    /// Limit reached; carries retry-after seconds.
    Exceeded(u64),
    /// Locked out; carries retry-after seconds.
    Lockout(u64),
    /// No evictable row exists at capacity for a new key.
    CapacityExhausted,
}

/// Outcome of [`SharedStateStore::record_rate_hits_dual`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualRateHitOutcome {
    /// Both keys recorded and admitted.
    Admitted,
    /// First key rejected; neither key recorded.
    FirstRejected(RateHitRejection),
    /// Second key rejected; neither key recorded.
    SecondRejected(RateHitRejection),
}

impl From<RateHitOutcome> for RateHitRejection {
    fn from(outcome: RateHitOutcome) -> Self {
        match outcome {
            RateHitOutcome::Admitted { .. } => RateHitRejection::Exceeded(1),
            RateHitOutcome::Exceeded {
                retry_after_secs, ..
            } => RateHitRejection::Exceeded(retry_after_secs),
            RateHitOutcome::Lockout {
                retry_after_secs, ..
            } => RateHitRejection::Lockout(retry_after_secs),
            RateHitOutcome::CapacityExhausted => RateHitRejection::CapacityExhausted,
        }
    }
}

/// Capacity rejection of a dual recording, attributed to the new key
/// that does not fit: with room for one new key the second new key
/// loses; existing keys are exempt.
#[allow(dead_code)]
pub(crate) fn dual_capacity_outcome(
    first_new: bool,
    second_new: bool,
    max_entries: usize,
) -> DualRateHitOutcome {
    debug_assert!(first_new || second_new);
    if first_new && (!second_new || max_entries == 0) {
        DualRateHitOutcome::FirstRejected(RateHitRejection::CapacityExhausted)
    } else {
        DualRateHitOutcome::SecondRejected(RateHitRejection::CapacityExhausted)
    }
}

/// Backend-agnostic shared state for rate limiting and OAuth state claims.
///
/// Every backend re-samples time at its serialized write point (under the
/// row lock, store lock, post-read evaluation, or in-transaction DB clock);
/// callers never supply an evaluation instant.
/// Store failures are [`AppError`], never outcome variants.
#[async_trait]
pub trait SharedStateStore: Send + Sync {
    /// Current instant for this store. Backends with a database clock
    /// sample it inside their transactions instead of calling this.
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    /// Override the sampled instant with `now` (`None` restores real time).
    /// Test-only hook; the provided implementation is a no-op.
    #[cfg(any(test, feature = "test-utils"))]
    fn set_test_now(&self, _now: Option<DateTime<Utc>>) {}

    /// Record one attempt under `key` and evaluate the window.
    ///
    /// New-key path: prune expired rows first, then while over
    /// `max_entries` evict the unlocked row with smallest `expires_at`
    /// (tie-break smallest key), excluding the incoming key. Locked rows
    /// are never evicted. `CapacityExhausted` only when no evictable row
    /// exists or `max_entries == 0`. Existing keys are exempt from capacity.
    async fn record_rate_hit(
        &self,
        key: &str,
        window: Duration,
        max_attempts: u32,
        cooldown: Option<Duration>,
        max_entries: usize,
    ) -> Result<RateHitOutcome, AppError>;

    /// Record one attempt under each key as a single both-or-neither store
    /// operation: both admitted, or neither key recorded. A rejection
    /// writes nothing (prior charges on either key stay intact) and never
    /// erases another replica's hit or lockout. Eviction excludes both
    /// keys. Equal keys charge the same row twice, sequentially, under
    /// the same both-or-neither rule.
    async fn record_rate_hits_dual(
        &self,
        first_key: &str,
        first: RateHitSpec,
        second_key: &str,
        second: RateHitSpec,
        max_entries: usize,
    ) -> Result<DualRateHitOutcome, AppError> {
        let first_outcome = self
            .record_rate_hit(
                first_key,
                first.window,
                first.max_attempts,
                first.cooldown,
                max_entries,
            )
            .await?;
        if !matches!(first_outcome, RateHitOutcome::Admitted { .. }) {
            return Ok(DualRateHitOutcome::FirstRejected(RateHitRejection::from(
                first_outcome,
            )));
        }
        let second_outcome = self
            .record_rate_hit(
                second_key,
                second.window,
                second.max_attempts,
                second.cooldown,
                max_entries,
            )
            .await?;
        if matches!(second_outcome, RateHitOutcome::Admitted { .. }) {
            return Ok(DualRateHitOutcome::Admitted);
        }
        let first_newly_inserted = matches!(
            first_outcome,
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        let rollback = if first_newly_inserted {
            self.reset_rate_key(first_key).await
        } else {
            self.pop_rate_attempt(first_key, first.window).await
        };
        let _ = rollback;
        Ok(DualRateHitOutcome::SecondRejected(RateHitRejection::from(
            second_outcome,
        )))
    }

    /// Remove the most recent recorded attempt under `key`, if any.
    async fn pop_rate_attempt(&self, key: &str, window: Duration) -> Result<(), AppError>;
    /// Delete any rate-limit row under `key`.
    async fn reset_rate_key(&self, key: &str) -> Result<(), AppError>;
    /// Remaining lockout seconds for `key` (minimum 1), if locked out.
    async fn remaining_cooldown(&self, key: &str) -> Result<Option<u64>, AppError>;
    /// Delete expired rate-limit and consumed-state rows; returns rows deleted.
    async fn prune_expired(&self) -> Result<u64, AppError>;
    /// Claim a single-use OAuth state hash; `true` only for the claiming call.
    async fn claim_oauth_state(
        &self,
        token_hash: [u8; 32],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AppError>;
}

/// Kind of a pure window evaluation, before insertion tracking is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum RateHitKind {
    Admitted,
    Exceeded(u64),
    Lockout(u64),
}

/// Result of [`evaluate_rate_window`]: kind plus the row state to persist.
///
/// Attempt timestamps and instants are epoch microseconds, matching the
/// JSON `attempts` column, so backends pass stored values straight through.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct RateWindowEvaluation {
    pub(crate) kind: RateHitKind,
    pub(crate) attempts: Vec<i64>,
    pub(crate) locked_until: Option<i64>,
    pub(crate) expires_at: i64,
}

#[allow(dead_code)]
fn ceil_secs(micros: i128) -> u64 {
    if micros <= 0 {
        return 1;
    }
    u64::try_from((micros + 999_999) / 1_000_000)
        .unwrap_or(u64::MAX)
        .max(1)
}

#[allow(dead_code)]
fn add_micros(at: i64, delta_micros: u128) -> i64 {
    (i128::from(at) + i128::try_from(delta_micros).unwrap_or(i128::MAX))
        .clamp(i64::MIN.into(), i64::MAX.into()) as i64
}

/// Row `expires_at`: later of lockout end and last attempt plus window.
/// An empty, unlocked state expires at `now` (immediately prunable).
#[allow(dead_code)]
pub(crate) fn rate_row_expires_at(
    attempts: &[i64],
    locked_until: Option<i64>,
    now: i64,
    window: Duration,
) -> i64 {
    let window_end = attempts
        .iter()
        .max()
        .map_or(now, |last| add_micros(*last, window.as_micros()));
    locked_until.map_or(window_end, |until| until.max(window_end))
}

/// Remaining lockout seconds from a stored lockout instant, if still active.
#[allow(dead_code)]
pub(crate) fn remaining_cooldown_secs(locked_until: Option<i64>, now: i64) -> Option<u64> {
    let until = locked_until?;
    if until <= now {
        return None;
    }
    Some(ceil_secs(i128::from(until) - i128::from(now)))
}

/// Pure sliding-window evaluation shared by every backend and the fake.
///
/// Reproduces the in-process limiter semantics exactly: an active lockout
/// rejects and records nothing; an expired lockout clears attempts; attempts
/// at or past the window age are pruned; at-max sets a lockout when a
/// cooldown is given, otherwise rejects with seconds until the oldest
/// attempt leaves the window (full window for an empty list, only reachable
/// at `max_attempts == 0`); below max appends `now` and admits.
#[allow(dead_code)]
pub(crate) fn evaluate_rate_window(
    stored_attempts: &[i64],
    stored_locked_until: Option<i64>,
    now: i64,
    window: Duration,
    max_attempts: u32,
    cooldown: Option<Duration>,
) -> RateWindowEvaluation {
    if let Some(secs) = remaining_cooldown_secs(stored_locked_until, now) {
        let attempts = stored_attempts.to_vec();
        return RateWindowEvaluation {
            kind: RateHitKind::Lockout(secs),
            expires_at: rate_row_expires_at(&attempts, stored_locked_until, now, window),
            locked_until: stored_locked_until,
            attempts,
        };
    }

    let clear = stored_locked_until.is_some();
    let mut attempts: Vec<i64> = if clear {
        Vec::new()
    } else {
        stored_attempts.to_vec()
    };
    let window_micros = window.as_micros();
    attempts.retain(|&t| {
        i128::from(now) - i128::from(t) < i128::try_from(window_micros).unwrap_or(i128::MAX)
    });

    if attempts.len() as u32 >= max_attempts {
        if let Some(cd) = cooldown {
            let locked_until = add_micros(now, cd.as_micros());
            return RateWindowEvaluation {
                kind: RateHitKind::Lockout(ceil_secs(
                    i128::try_from(cd.as_micros()).unwrap_or(i128::MAX),
                )),
                expires_at: rate_row_expires_at(&attempts, Some(locked_until), now, window),
                locked_until: Some(locked_until),
                attempts,
            };
        }
        let remaining_micros = match attempts.iter().min() {
            Some(oldest) => {
                let age = i128::from(now) - i128::from(*oldest);
                i128::try_from(window_micros).unwrap_or(i128::MAX) - age
            }
            None => i128::try_from(window_micros).unwrap_or(i128::MAX),
        };
        return RateWindowEvaluation {
            kind: RateHitKind::Exceeded(ceil_secs(remaining_micros)),
            expires_at: rate_row_expires_at(&attempts, None, now, window),
            locked_until: None,
            attempts,
        };
    }

    attempts.push(now);
    RateWindowEvaluation {
        kind: RateHitKind::Admitted,
        expires_at: rate_row_expires_at(&attempts, None, now, window),
        locked_until: None,
        attempts,
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default)]
struct FakeWindow {
    attempts: Vec<i64>,
    locked_until: Option<i64>,
    expires_at: i64,
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default)]
struct FakeSharedState {
    windows: HashMap<String, FakeWindow>,
    claims: HashMap<[u8; 32], DateTime<Utc>>,
}

/// In-memory [`SharedStateStore`] fake for tests.
///
/// Proves limiter logic only, never database atomicity. Clone it (or wrap it
/// in `Arc`) to share one instance between two limiter objects.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Default)]
pub struct InMemorySharedStateStore {
    state: Arc<Mutex<FakeSharedState>>,
    inject_error: Arc<AtomicBool>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemorySharedStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// When `true`, every operation returns a database-unavailable error.
    pub fn set_inject_error(&self, inject: bool) {
        self.inject_error.store(inject, Ordering::Release);
    }

    fn check_error(&self) -> Result<(), AppError> {
        if self.inject_error.load(Ordering::Acquire) {
            return Err(AppError::DatabaseUnavailable(DbError::new(
                "Database unavailable",
            )));
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FakeSharedState>, AppError> {
        self.state
            .lock()
            .map_err(|_| AppError::DatabaseUnavailable(DbError::new("Database unavailable")))
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn now_micros(now: DateTime<Utc>) -> i64 {
    now.timestamp_micros()
}

#[cfg(any(test, feature = "test-utils"))]
#[async_trait]
impl SharedStateStore for InMemorySharedStateStore {
    async fn record_rate_hit(
        &self,
        key: &str,
        window: Duration,
        max_attempts: u32,
        cooldown: Option<Duration>,
        max_entries: usize,
    ) -> Result<RateHitOutcome, AppError> {
        self.check_error()?;
        let now_us = now_micros(Utc::now());
        let mut state = self.lock()?;

        let newly_inserted = !state.windows.contains_key(key);
        if newly_inserted {
            // Prune-before-count: expired rows must not consume capacity.
            state.windows.retain(|_, row| row.expires_at > now_us);
            if max_entries == 0 {
                return Ok(RateHitOutcome::CapacityExhausted);
            }
            while state.windows.len() >= max_entries {
                let victim = state
                    .windows
                    .iter()
                    .filter(|(k, row)| row.locked_until.is_none() && k.as_str() != key)
                    .min_by(|(ka, a), (kb, b)| {
                        a.expires_at.cmp(&b.expires_at).then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone());
                let Some(victim) = victim else {
                    return Ok(RateHitOutcome::CapacityExhausted);
                };
                state.windows.remove(&victim);
            }
        }

        let (stored_attempts, stored_locked) = state.windows.get(key).map_or_else(
            || (Vec::new(), None),
            |row| (row.attempts.clone(), row.locked_until),
        );
        let eval = evaluate_rate_window(
            &stored_attempts,
            stored_locked,
            now_us,
            window,
            max_attempts,
            cooldown,
        );
        let outcome = match eval.kind {
            RateHitKind::Admitted => RateHitOutcome::Admitted { newly_inserted },
            RateHitKind::Exceeded(secs) => RateHitOutcome::Exceeded {
                retry_after_secs: secs,
                newly_inserted,
            },
            RateHitKind::Lockout(secs) => RateHitOutcome::Lockout {
                retry_after_secs: secs,
                newly_inserted,
            },
        };
        state.windows.insert(
            key.to_string(),
            FakeWindow {
                attempts: eval.attempts,
                locked_until: eval.locked_until,
                expires_at: eval.expires_at,
            },
        );
        Ok(outcome)
    }

    async fn pop_rate_attempt(&self, key: &str, window: Duration) -> Result<(), AppError> {
        self.check_error()?;
        let mut state = self.lock()?;
        if let Some(row) = state.windows.get_mut(key) {
            row.attempts.pop();
            row.expires_at = rate_row_expires_at(
                &row.attempts,
                row.locked_until,
                now_micros(Utc::now()),
                window,
            );
        }
        Ok(())
    }

    async fn reset_rate_key(&self, key: &str) -> Result<(), AppError> {
        self.check_error()?;
        self.lock()?.windows.remove(key);
        Ok(())
    }

    async fn remaining_cooldown(&self, key: &str) -> Result<Option<u64>, AppError> {
        self.check_error()?;
        let state = self.lock()?;
        Ok(match state.windows.get(key) {
            Some(row) => remaining_cooldown_secs(row.locked_until, now_micros(Utc::now())),
            None => None,
        })
    }

    async fn prune_expired(&self) -> Result<u64, AppError> {
        self.check_error()?;
        let now = Utc::now();
        let now_us = now_micros(now);
        let mut state = self.lock()?;
        let windows_before = state.windows.len();
        state.windows.retain(|_, row| row.expires_at > now_us);
        let claims_before = state.claims.len();
        state.claims.retain(|_, expires_at| *expires_at > now);
        let removed = (windows_before - state.windows.len()) + (claims_before - state.claims.len());
        Ok(u64::try_from(removed).unwrap_or(u64::MAX))
    }

    async fn claim_oauth_state(
        &self,
        token_hash: [u8; 32],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AppError> {
        self.check_error()?;
        let mut state = self.lock()?;
        let now = Utc::now();
        if expires_at <= now {
            return Ok(false);
        }
        if let Some(existing) = state.claims.get(&token_hash)
            && *existing > now
        {
            return Ok(false);
        }
        state.claims.insert(token_hash, expires_at);
        Ok(true)
    }
}

#[cfg(test)]
mod shared_state_tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid test timestamp")
    }

    #[test]
    fn admitted_below_max_appends_and_expires_after_window() {
        let eval = evaluate_rate_window(
            &[1_000_000],
            None,
            2_000_000,
            Duration::from_secs(60),
            5,
            None,
        );
        assert_eq!(eval.kind, RateHitKind::Admitted);
        assert_eq!(eval.attempts, vec![1_000_000, 2_000_000]);
        assert_eq!(eval.locked_until, None);
        assert_eq!(eval.expires_at, 62_000_000);
    }

    #[test]
    fn active_lockout_rejects_and_records_nothing() {
        // Locked until 5s, now 2s: 3s remain, attempts untouched.
        let eval = evaluate_rate_window(
            &[1_000_000],
            Some(5_000_000),
            2_000_000,
            Duration::from_secs(60),
            5,
            Some(Duration::from_secs(9)),
        );
        assert_eq!(eval.kind, RateHitKind::Lockout(3));
        assert_eq!(eval.attempts, vec![1_000_000]);
        assert_eq!(eval.locked_until, Some(5_000_000));
    }

    #[test]
    fn lockout_expiring_exactly_at_now_clears_attempts() {
        let eval = evaluate_rate_window(
            &[1_000_000, 1_500_000],
            Some(2_000_000),
            2_000_000,
            Duration::from_secs(60),
            5,
            None,
        );
        assert_eq!(eval.kind, RateHitKind::Admitted);
        assert_eq!(eval.attempts, vec![2_000_000]);
        assert_eq!(eval.locked_until, None);
    }

    #[test]
    fn expired_lockout_clears_even_when_attempts_would_fill_window() {
        let eval = evaluate_rate_window(
            &[1_000_000, 1_000_001],
            Some(1_500_000),
            2_000_000,
            Duration::from_secs(60),
            2,
            Some(Duration::from_secs(30)),
        );
        assert_eq!(eval.kind, RateHitKind::Admitted);
        assert_eq!(eval.attempts, vec![2_000_000]);
    }

    #[test]
    fn window_pruning_drops_attempts_at_or_past_window_age() {
        // now=61s, window=60s: attempt at 1s is exactly 60s old -> pruned.
        let eval = evaluate_rate_window(
            &[1_000_000, 2_000_000],
            None,
            61_000_000,
            Duration::from_secs(60),
            2,
            None,
        );
        assert_eq!(eval.kind, RateHitKind::Admitted);
        assert_eq!(eval.attempts, vec![2_000_000, 61_000_000]);
    }

    #[test]
    fn at_max_with_cooldown_sets_lockout() {
        let eval = evaluate_rate_window(
            &[1_000_000, 2_000_000],
            None,
            3_000_000,
            Duration::from_secs(60),
            2,
            Some(Duration::from_secs(30)),
        );
        assert_eq!(eval.kind, RateHitKind::Lockout(30));
        assert_eq!(eval.locked_until, Some(33_000_000));
        assert_eq!(eval.attempts, vec![1_000_000, 2_000_000]);
        // Later of lockout end (33s) and last attempt + window (62s).
        assert_eq!(eval.expires_at, 62_000_000);
    }

    #[test]
    fn at_max_without_cooldown_reports_oldest_window_exit() {
        // Oldest at 1s, now 3.5s, window 60s -> 57.5s -> ceiling 58.
        let eval = evaluate_rate_window(
            &[1_000_000, 2_000_000],
            None,
            3_500_000,
            Duration::from_secs(60),
            2,
            None,
        );
        assert_eq!(eval.kind, RateHitKind::Exceeded(58));
        assert_eq!(eval.attempts.len(), 2);
    }

    #[test]
    fn max_zero_exceeded_advertises_full_window_on_empty_attempts() {
        let eval = evaluate_rate_window(&[], None, 2_000_000, Duration::from_secs(60), 0, None);
        assert_eq!(eval.kind, RateHitKind::Exceeded(60));
        assert!(eval.attempts.is_empty());
        assert_eq!(eval.expires_at, 2_000_000);
    }

    #[test]
    fn empty_unlocked_state_expires_at_now() {
        let eval = evaluate_rate_window(&[], None, 2_000_000, Duration::ZERO, 0, None);
        assert_eq!(eval.kind, RateHitKind::Exceeded(1));
        assert_eq!(eval.expires_at, 2_000_000);
    }

    #[test]
    fn remaining_cooldown_ceils_and_expires_at_boundary() {
        assert_eq!(remaining_cooldown_secs(Some(2_500_000), 2_000_000), Some(1));
        assert_eq!(remaining_cooldown_secs(Some(2_000_000), 2_000_000), None);
        assert_eq!(remaining_cooldown_secs(None, 2_000_000), None);
        assert_eq!(remaining_cooldown_secs(Some(1_000_000), 2_000_000), None);
    }

    #[tokio::test]
    async fn fake_admit_to_lockout_sequence() {
        let store = InMemorySharedStateStore::new();
        let window = Duration::from_secs(60);
        let cd = Some(Duration::from_secs(300));
        assert_eq!(
            store
                .record_rate_hit("k", at(1000), window, 2, cd, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(
            store
                .record_rate_hit("k", at(1001), window, 2, cd, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: false
            }
        );
        assert_eq!(
            store
                .record_rate_hit("k", at(1002), window, 2, cd, 10)
                .await
                .unwrap(),
            RateHitOutcome::Lockout {
                retry_after_secs: 300,
                newly_inserted: false
            }
        );
        // Active lockout: still rejected, nothing recorded, full cooldown left.
        assert_eq!(
            store
                .record_rate_hit("k", at(1003), window, 2, cd, 10)
                .await
                .unwrap(),
            RateHitOutcome::Lockout {
                retry_after_secs: 299,
                newly_inserted: false
            }
        );
        assert_eq!(
            store.remaining_cooldown("k", at(1004)).await.unwrap(),
            Some(298)
        );
        assert_eq!(
            store.remaining_cooldown("unknown", at(1004)).await.unwrap(),
            None
        );
        // After lockout expiry the budget is fresh.
        assert_eq!(
            store
                .record_rate_hit("k", at(1302), window, 2, cd, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: false
            }
        );
    }

    #[tokio::test]
    async fn fake_pop_reset_and_prune() {
        let store = InMemorySharedStateStore::new();
        let window = Duration::from_secs(60);
        store
            .record_rate_hit("k", at(2000), window, 2, None, 10)
            .await
            .unwrap();
        store
            .record_rate_hit("k", at(2001), window, 2, None, 10)
            .await
            .unwrap();
        assert!(matches!(
            store
                .record_rate_hit("k", at(2002), window, 2, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Exceeded { .. }
        ));
        // Pop frees one slot.
        store.pop_rate_attempt("k", at(2003), window).await.unwrap();
        assert_eq!(
            store
                .record_rate_hit("k", at(2004), window, 2, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: false
            }
        );
        // Reset deletes the row; next hit is a fresh insertion.
        store.reset_rate_key("k").await.unwrap();
        assert_eq!(
            store
                .record_rate_hit("k", at(2005), window, 2, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        // Window passed: expires_at (2065) <= now (2066) -> pruned, count 1.
        assert_eq!(store.prune_expired(at(2066)).await.unwrap(), 1);
        assert_eq!(store.prune_expired(at(2066)).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn fake_capacity_prunes_expired_before_counting() {
        let store = InMemorySharedStateStore::new();
        let window = Duration::from_secs(10);
        store
            .record_rate_hit("a", at(3000), window, 5, None, 1)
            .await
            .unwrap();
        // "a" expired by 3011 (expires 3010); capacity 1 must admit "b".
        assert_eq!(
            store
                .record_rate_hit("b", at(3011), window, 5, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        // Live unlocked "b" is evictable: "c" is admitted, evicting "b".
        // "c" expiry is later, so re-hitting "b" evicts "c" and "b"
        // restarts as newly inserted (its counter was lost).
        assert_eq!(
            store
                .record_rate_hit("c", at(3012), window, 5, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(
            store
                .record_rate_hit("b", at(3013), window, 1, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        // Existing key still evaluated at full capacity.
        assert!(matches!(
            store
                .record_rate_hit("b", at(3014), window, 1, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::Exceeded { .. }
        ));
    }

    #[tokio::test]
    async fn fake_capacity_evicts_soonest_expiring_unlocked_only() {
        let store = InMemorySharedStateStore::new();
        let window = Duration::from_secs(60);
        // "early" expires soonest, "late" later, "locked" never evictable.
        store
            .record_rate_hit("early", at(4000), Duration::from_secs(10), 5, None, 3)
            .await
            .unwrap();
        store
            .record_rate_hit("late", at(4000), window, 5, None, 3)
            .await
            .unwrap();
        // Seed lockout on "locked": max 0 with cooldown locks on first hit.
        store
            .record_rate_hit(
                "locked",
                at(4000),
                window,
                0,
                Some(Duration::from_secs(300)),
                3,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .record_rate_hit("new", at(4001), window, 5, None, 3)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        // "early" was evicted: re-hit is newly inserted (evicting "late",
        // next soonest unlocked), while "locked" survives the flood.
        assert_eq!(
            store
                .record_rate_hit("early", at(4002), window, 5, None, 3)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert!(matches!(
            store
                .record_rate_hit("locked", at(4003), window, 5, None, 3)
                .await
                .unwrap(),
            RateHitOutcome::Lockout { .. }
        ));
    }

    #[tokio::test]
    async fn fake_capacity_all_locked_and_zero_cap_exhaust() {
        let store = InMemorySharedStateStore::new();
        let window = Duration::from_secs(60);
        store
            .record_rate_hit(
                "locked",
                at(5000),
                window,
                0,
                Some(Duration::from_secs(300)),
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .record_rate_hit("new", at(5001), window, 5, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::CapacityExhausted
        );
        assert_eq!(
            store
                .record_rate_hit("zero", at(5001), window, 5, None, 0)
                .await
                .unwrap(),
            RateHitOutcome::CapacityExhausted
        );
        // Locked row survived both attempts.
        assert!(matches!(
            store
                .record_rate_hit("locked", at(5002), window, 5, None, 1)
                .await
                .unwrap(),
            RateHitOutcome::Lockout { .. }
        ));
    }

    #[tokio::test]
    async fn fake_max_zero_new_key_is_exceeded_and_inserted() {
        let store = InMemorySharedStateStore::new();
        assert_eq!(
            store
                .record_rate_hit("z", at(4000), Duration::from_secs(60), 0, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Exceeded {
                retry_after_secs: 60,
                newly_inserted: true
            }
        );
    }

    #[tokio::test]
    async fn fake_claim_succeeds_once_and_reclaims_expired_hash() {
        let store = InMemorySharedStateStore::new();
        let hash = [7u8; 32];
        let future = Utc::now() + Duration::from_secs(3600);
        assert!(store.claim_oauth_state(hash, future).await.unwrap());
        assert!(!store.claim_oauth_state(hash, future).await.unwrap());
        // Expired incoming claim is rejected; an expired stored row re-claims.
        let past = Utc::now() - Duration::from_secs(3600);
        assert!(!store.claim_oauth_state([9u8; 32], past).await.unwrap());
        let soon = Utc::now() + Duration::from_millis(10);
        assert!(store.claim_oauth_state([9u8; 32], soon).await.unwrap());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(store.claim_oauth_state([9u8; 32], future).await.unwrap());
        assert!(!store.claim_oauth_state([9u8; 32], future).await.unwrap());
        // Untouched expired claim is pruned.
        let soon = Utc::now() + Duration::from_millis(10);
        assert!(store.claim_oauth_state([11u8; 32], soon).await.unwrap());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(store.prune_expired(Utc::now()).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn fake_shared_clone_and_error_injection() {
        let store = InMemorySharedStateStore::new();
        let shared = store.clone();
        store
            .record_rate_hit("k", at(5000), Duration::from_secs(60), 5, None, 10)
            .await
            .unwrap();
        // Same underlying state through the clone.
        assert_eq!(
            shared.remaining_cooldown("k", at(5000)).await.unwrap(),
            None
        );
        shared.set_inject_error(true);
        let err = store
            .record_rate_hit("k", at(5001), Duration::from_secs(60), 5, None, 10)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::DatabaseUnavailable(_)));
        let rendered = format!("{err:?}");
        assert!(
            !rendered.contains("\"k\""),
            "error must not carry the key: {rendered}"
        );
        shared.set_inject_error(false);
        assert!(matches!(
            store
                .record_rate_hit("k", at(5002), Duration::from_secs(60), 5, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted { .. }
        ));
    }
}
