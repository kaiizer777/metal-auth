//! Sliding-window rate limiter backed by a shared state store.

use std::{sync::Arc, time::Duration};

use tokio::time::sleep;

use crate::{
    config::{RateLimitConfig, TotpConfig},
    db::{DualRateHitOutcome, RateHitOutcome, RateHitRejection, RateHitSpec, SharedStateStore},
    error::{AppError, ConfigError, ErrorCode},
};

/// Default maximum entries maintained in the shared store. Past this cap,
/// expired rows are evicted first, then the soonest-expiring unlocked rows;
/// admission is rejected only when no row is evictable (or the cap is zero).
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Truncate `s` to at most `max_bytes` without splitting a multi-byte UTF-8 character boundary.
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        s
    } else {
        &s[..s.floor_char_boundary(max_bytes)]
    }
}

/// Key admission outcome indicating whether a key was newly inserted or already present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAdmission {
    /// Key was already present as a row in the shared state store.
    Existing,
    /// Key was newly inserted as a row in the shared state store.
    NewlyInserted,
}

/// Detailed reason for a rate limit rejection.
///
/// Non-exhaustive: [`RateLimitRejection::Exceeded`] gained its window payload in `0.1.0`,
/// and further rejection detail must land without breaking callers. Match with a wildcard.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitRejection {
    /// Active lockout duration in whole seconds (minimum 1s, ceiling rounded).
    Lockout(u64),
    /// Attempt limit exceeded for the sliding window; carries the whole seconds until the
    /// oldest admitted attempt leaves the window (minimum 1s, ceiling rounded).
    Exceeded(u64),
    /// Maximum capacity of rate limiter entries exceeded.
    CapacityExhausted,
    /// The shared state store could not record the attempt.
    StoreUnavailable,
}

impl RateLimitRejection {
    /// Return the `Retry-After` header value in seconds, if applicable.
    ///
    /// `None` for [`RateLimitRejection::CapacityExhausted`] and
    /// [`RateLimitRejection::StoreUnavailable`]: neither admitted an attempt,
    /// so neither has a window to advertise.
    #[must_use]
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Lockout(secs) | Self::Exceeded(secs) => Some(*secs),
            Self::CapacityExhausted | Self::StoreUnavailable => None,
        }
    }

    /// Return HTTP status code corresponding to this rejection.
    #[must_use]
    pub fn status_code(&self) -> http::StatusCode {
        http::StatusCode::TOO_MANY_REQUESTS
    }

    /// Return application error code corresponding to this rejection.
    #[must_use]
    pub fn error_code(&self) -> ErrorCode {
        ErrorCode::RateLimitExceeded
    }
}

impl std::fmt::Display for RateLimitRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lockout(secs) => write!(f, "rate limit lockout: retry after {secs}s"),
            Self::Exceeded(secs) => write!(f, "rate limit exceeded: retry after {secs}s"),
            Self::CapacityExhausted => write!(f, "rate limiter capacity exhausted"),
            Self::StoreUnavailable => write!(f, "rate limiter store unavailable"),
        }
    }
}

impl std::error::Error for RateLimitRejection {}

impl From<RateLimitRejection> for AppError {
    fn from(_: RateLimitRejection) -> Self {
        Self::from_code(ErrorCode::RateLimitExceeded)
    }
}

/// Sliding-window rate limiter backed by a shared state store.
#[derive(Clone)]
pub struct RateLimiter {
    config: RateLimitConfig,
    max_entries: usize,
    store: Arc<dyn SharedStateStore>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("config", &self.config)
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl RateLimiter {
    /// Construct a rate limiter with the provided configuration and default capacity.
    ///
    /// State lives in `store`, so budgets hold across replicas. Every
    /// check/record/reset operation is async and fails closed
    /// ([`RateLimitRejection::StoreUnavailable`]) when the store errors.
    ///
    /// An enabled config must pass [`RateLimitConfig::validate`]; a
    /// disabled config must be re-validated before it is ever re-enabled.
    pub fn with_config(
        config: RateLimitConfig,
        store: Arc<dyn SharedStateStore>,
    ) -> Result<Self, ConfigError> {
        Self::with_config_and_capacity(config, DEFAULT_MAX_ENTRIES, store)
    }

    /// Construct a rate limiter with explicit configuration, capacity, and store.
    /// Operations are async against `store` and fail closed on store error.
    pub fn with_config_and_capacity(
        config: RateLimitConfig,
        max_entries: usize,
        store: Arc<dyn SharedStateStore>,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            max_entries,
            store,
        })
    }

    /// Format a bounded account key for rate limiting: `{prefix}:{truncated_account}`.
    #[must_use]
    pub fn format_account_key(prefix: &str, account: &str) -> String {
        let bounded = truncate_utf8(account, 255);
        format!("{prefix}:{bounded}")
    }

    /// Format the `totp:ip:<ip>` budget key.
    #[must_use]
    pub fn totp_ip_key(ip: &str) -> String {
        Self::format_account_key("totp:ip", ip)
    }

    /// Format the `totp:user:<user_id>` budget key.
    #[must_use]
    pub fn totp_user_key(user_id: uuid::Uuid) -> String {
        Self::format_account_key("totp:user", &user_id.to_string())
    }

    /// Format the `totp:enroll:ip:<ip>` budget key.
    #[must_use]
    pub fn totp_enroll_ip_key(ip: &str) -> String {
        Self::format_account_key("totp:enroll:ip", ip)
    }

    /// Format the `totp:enroll:user:<user_id>` budget key.
    #[must_use]
    pub fn totp_enroll_user_key(user_id: uuid::Uuid) -> String {
        Self::format_account_key("totp:enroll:user", &user_id.to_string())
    }

    /// Format the `totp:confirm:ip:<ip>` budget key.
    #[must_use]
    pub fn totp_confirm_ip_key(ip: &str) -> String {
        Self::format_account_key("totp:confirm:ip", ip)
    }

    /// Format the `totp:confirm:user:<user_id>` budget key.
    #[must_use]
    pub fn totp_confirm_user_key(user_id: uuid::Uuid) -> String {
        Self::format_account_key("totp:confirm:user", &user_id.to_string())
    }

    fn key_prefix(key: &str) -> &str {
        key.split(':').next().unwrap_or("")
    }

    fn store_unavailable(key: &str, error: &AppError) -> RateLimitRejection {
        tracing::warn!(
            event = "rate_limiter_store_unavailable",
            key_prefix = Self::key_prefix(key),
            error = %error,
        );
        RateLimitRejection::StoreUnavailable
    }

    /// Record one attempt via the store and map its outcome.
    async fn check_internal(
        &self,
        key: &str,
        max: u32,
        window: Duration,
        cooldown: Option<Duration>,
    ) -> (KeyAdmission, Result<(), RateLimitRejection>) {
        let outcome = match self
            .store
            .record_rate_hit(key, window, max, cooldown, self.max_entries)
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                return (
                    KeyAdmission::Existing,
                    Err(Self::store_unavailable(key, &e)),
                );
            }
        };

        let newly_inserted = match outcome {
            RateHitOutcome::Admitted { newly_inserted } => newly_inserted,
            RateHitOutcome::Exceeded { newly_inserted, .. }
            | RateHitOutcome::Lockout { newly_inserted, .. } => newly_inserted,
            RateHitOutcome::CapacityExhausted => false,
        };
        let admission = if newly_inserted {
            KeyAdmission::NewlyInserted
        } else {
            KeyAdmission::Existing
        };
        let result = match outcome {
            RateHitOutcome::Admitted { .. } => Ok(()),
            RateHitOutcome::Exceeded {
                retry_after_secs, ..
            } => Err(RateLimitRejection::Exceeded(retry_after_secs)),
            RateHitOutcome::Lockout {
                retry_after_secs, ..
            } => Err(RateLimitRejection::Lockout(retry_after_secs)),
            RateHitOutcome::CapacityExhausted => Err(RateLimitRejection::CapacityExhausted),
        };
        (admission, result)
    }

    /// Check if an action under `key` is allowed given explicit `max` attempts within `window`.
    pub async fn allow(&self, key: &str, max: u32, window: Duration) -> bool {
        let (_, res) = self.check_internal(key, max, window, None).await;
        res.is_ok()
    }

    /// Return the configured cooldown period in seconds for 429 Retry-After headers.
    pub fn cooldown_secs(&self) -> u64 {
        self.config.login_cooldown_secs
    }

    /// Return remaining lockout duration in seconds (minimum 1s) if key is actively locked out.
    pub async fn remaining_cooldown(&self, key: &str) -> Result<Option<u64>, AppError> {
        self.store.remaining_cooldown(key).await
    }

    /// Check rate limit against configured rules and enforce cooldown on exceed.
    pub async fn check_rate_limit(&self, key: &str) -> Result<(), AppError> {
        if !self.config.enabled {
            return Ok(());
        }
        let (_, res) = self
            .check_internal(
                key,
                self.config.max_attempts,
                self.config.window(),
                Some(self.config.cooldown()),
            )
            .await;
        res.map_err(AppError::from)
    }

    /// Check rate limit for an IP address.
    pub async fn check_ip(&self, ip: &str) -> Result<(), RateLimitRejection> {
        if !self.config.enabled {
            return Ok(());
        }
        let key = format!("ip:{ip}");
        let (_, res) = self
            .check_internal(
                &key,
                self.config.max_attempts,
                self.config.window(),
                Some(self.config.cooldown()),
            )
            .await;
        res
    }

    /// Check rate limit for an account identifier (normalized email).
    pub async fn check_account(&self, account: &str) -> Result<(), RateLimitRejection> {
        if !self.config.enabled {
            return Ok(());
        }
        let key = Self::format_account_key("account", account);
        let (_, res) = self
            .check_internal(
                &key,
                self.config.max_attempts,
                self.config.window(),
                Some(self.config.cooldown()),
            )
            .await;
        res
    }

    /// Record one failed credential attempt against the account budget.
    ///
    /// Charges the same `account:` key as [`Self::check_account`] with the
    /// same parameters, but callers must not gate on its result: it is a
    /// failure counter only (see login handler). Disabled config records
    /// nothing and touches no store.
    pub async fn record_failed_account_attempt(
        &self,
        account: &str,
    ) -> Result<(), RateLimitRejection> {
        self.check_account(account).await
    }

    /// Check the TOTP IP budget (`totp:ip:<ip>`).
    ///
    /// Runs regardless of [`RateLimitConfig::enabled`]: the Phase 5 switch must not
    /// silently disable second-factor brute-force protection, and these keys are
    /// disjoint from the `ip:` / `account:` / `reset_account:` dimensions.
    ///
    /// Rejects with [`RateLimitRejection::Exceeded`], never `Lockout`: the rejection is a
    /// sliding-window exhaustion, and it carries the exact reopening instant for the
    /// handler's `Retry-After` instead of a synthetic lockout duration.
    pub async fn check_totp_ip_limit(
        &self,
        ip: &str,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_ip_key(ip);
        self.check_totp_window(
            &key,
            totp.rate_limit_ip_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    /// Check the TOTP per-user budget (`totp:user:<user_id>`).
    ///
    /// Same independence and rejection semantics as [`Self::check_totp_ip_limit`].
    pub async fn check_totp_user_limit(
        &self,
        user_id: uuid::Uuid,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_user_key(user_id);
        self.check_totp_window(
            &key,
            totp.rate_limit_user_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    async fn check_totp_window(
        &self,
        key: &str,
        max: u32,
        window_secs: u64,
    ) -> Result<(), RateLimitRejection> {
        let (_, res) = self
            .check_internal(key, max, Duration::from_secs(window_secs), None)
            .await;
        res
    }

    /// Check the enrollment IP budget (`totp:enroll:ip:<ip>`).
    ///
    /// Enrollment rotates a secret and hashes ten Argon2id codes per call, so it needs its own
    /// throttle. Separate keys keep a reroll loop from spending the attempts `/auth/totp/verify`
    /// and `/auth/totp/backup` need after login.
    pub async fn check_totp_enroll_ip_limit(
        &self,
        ip: &str,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_enroll_ip_key(ip);
        self.check_totp_window(
            &key,
            totp.rate_limit_ip_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    /// Check the enrollment per-user budget (`totp:enroll:user:<user_id>`).
    ///
    /// Same independence and rejection semantics as [`Self::check_totp_enroll_ip_limit`].
    pub async fn check_totp_enroll_user_limit(
        &self,
        user_id: uuid::Uuid,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_enroll_user_key(user_id);
        self.check_totp_window(
            &key,
            totp.rate_limit_user_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    /// Check the confirmation IP budget (`totp:confirm:ip:<ip>`).
    ///
    /// Confirmation checks one code, not the ten Argon2id hashes enrollment pays for, so it
    /// keeps its own budget: a reroll loop cannot lock a user out of finishing enrollment, and
    /// repeated bad confirmations cannot block a fresh enrollment.
    pub async fn check_totp_confirm_ip_limit(
        &self,
        ip: &str,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_confirm_ip_key(ip);
        self.check_totp_window(
            &key,
            totp.rate_limit_ip_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    /// Check the confirmation per-user budget (`totp:confirm:user:<user_id>`).
    ///
    /// Same independence and rejection semantics as [`Self::check_totp_confirm_ip_limit`].
    pub async fn check_totp_confirm_user_limit(
        &self,
        user_id: uuid::Uuid,
        totp: &TotpConfig,
    ) -> Result<(), RateLimitRejection> {
        let key = Self::totp_confirm_user_key(user_id);
        self.check_totp_window(
            &key,
            totp.rate_limit_user_max_attempts,
            totp.rate_limit_window_secs,
        )
        .await
    }

    /// Check rate limit for password reset requests.
    ///
    /// The account budget (`reset_account:{account}`) is isolated from login attempts,
    /// while the IP budget (`ip:{ip}`) is intentionally shared across authentication endpoints
    /// to mitigate distributed flooding.
    pub async fn check_password_reset(
        &self,
        ip: &str,
        account: &str,
    ) -> Result<(), RateLimitRejection> {
        let ip_key = format!("ip:{ip}");
        let acct_key = Self::format_account_key("reset_account", account);
        self.check_dual_keys(&ip_key, &acct_key).await
    }

    /// Check rate limit for verification-email resends.
    ///
    /// The account budget (`verify_resend_account:{account}`) is isolated from reset
    /// and login attempts, while the IP budget (`ip:{ip}`) is intentionally shared
    /// across authentication endpoints to mitigate distributed flooding.
    pub async fn check_verification_resend(
        &self,
        ip: &str,
        account: &str,
    ) -> Result<(), RateLimitRejection> {
        let ip_key = format!("ip:{ip}");
        let acct_key = Self::format_account_key("verify_resend_account", account);
        self.check_dual_keys(&ip_key, &acct_key).await
    }

    /// Evaluate dual-key rate limit: checks IP first, then account.
    pub async fn check_dual(&self, ip: &str, account: &str) -> Result<(), RateLimitRejection> {
        let ip_key = format!("ip:{ip}");
        let acct_key = Self::format_account_key("account", account);
        self.check_dual_keys(&ip_key, &acct_key).await
    }

    /// Internal dual-key evaluation as one atomic store recording.
    async fn check_dual_keys(
        &self,
        first_key: &str,
        second_key: &str,
    ) -> Result<(), RateLimitRejection> {
        if !self.config.enabled {
            return Ok(());
        }
        let spec = RateHitSpec {
            window: self.config.window(),
            max_attempts: self.config.max_attempts,
            cooldown: Some(self.config.cooldown()),
        };
        let outcome = match self
            .store
            .record_rate_hits_dual(first_key, spec, second_key, spec, self.max_entries)
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                return Err(Self::store_unavailable(first_key, &error));
            }
        };
        match outcome {
            DualRateHitOutcome::Admitted => Ok(()),
            DualRateHitOutcome::FirstRejected(rejection)
            | DualRateHitOutcome::SecondRejected(rejection) => Err(match rejection {
                RateHitRejection::Exceeded(secs) => RateLimitRejection::Exceeded(secs),
                RateHitRejection::Lockout(secs) => RateLimitRejection::Lockout(secs),
                RateHitRejection::CapacityExhausted => RateLimitRejection::CapacityExhausted,
            }),
        }
    }

    /// Reset rate limit counter for an account only, leaving IP counters intact.
    pub async fn reset_account(&self, account: &str) -> Result<(), AppError> {
        let key = Self::format_account_key("account", account);
        self.reset(&key).await
    }

    /// Reset all rate limit counters and lockouts for a specific key.
    pub async fn reset(&self, key: &str) -> Result<(), AppError> {
        self.store.reset_rate_key(key).await
    }

    /// Prune expired entries as of now; returns rows deleted.
    ///
    /// `_window` is retained for call-site compatibility: expiry is stored
    /// per row, so the store needs no window argument.
    pub async fn cleanup(&self, _window: Duration) -> Result<u64, AppError> {
        self.store.prune_expired().await
    }

    /// Spawn a background task periodically pruning expired keys.
    ///
    /// Holds only a [`std::sync::Weak`] reference: the loop exits on its own
    /// once every strong `Arc` (e.g. the owning `AppState`) is dropped, so no
    /// `JoinHandle` bookkeeping or explicit shutdown is required.
    pub fn start_cleanup_task(self: Arc<Self>, window: Duration) {
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::warn!(
                event = "rate_limiter_cleanup_skipped",
                reason = "no_tokio_runtime",
            );
            return;
        }

        let weak = Arc::downgrade(&self);
        drop(self);
        tokio::spawn(async move {
            loop {
                sleep(window).await;
                let Some(limiter) = weak.upgrade() else {
                    break;
                };
                match limiter.cleanup(window).await {
                    Ok(deleted) => {
                        tracing::debug!(event = "rate_limiter_cleanup", deleted,);
                    }
                    Err(e) => {
                        tracing::warn!(
                            event = "rate_limiter_cleanup_failed",
                            error = %e,
                        );
                    }
                }
                tokio::task::yield_now().await;
            }
        });
    }
}

/// Construct composite rate limit key formatted as `{action}|{identifier}`.
#[must_use]
pub fn rate_limit_key(action: &str, identifier: &str) -> String {
    format!("{action}|{identifier}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::InMemorySharedStateStore;

    fn fake_store() -> Arc<dyn SharedStateStore> {
        Arc::new(InMemorySharedStateStore::new())
    }

    fn limiter() -> RateLimiter {
        limiter_with(RateLimitConfig::default())
    }

    fn limiter_with(config: RateLimitConfig) -> RateLimiter {
        RateLimiter::with_config(config, fake_store()).expect("valid rate limit config")
    }

    fn limiter_with_capacity(config: RateLimitConfig, capacity: usize) -> RateLimiter {
        RateLimiter::with_config_and_capacity(config, capacity, fake_store())
            .expect("valid rate limit config")
    }

    #[test]
    fn with_config_rejects_enabled_zero_window() {
        let config = RateLimitConfig {
            enabled: true,
            window_secs: 0,
            ..RateLimitConfig::default()
        };
        assert!(matches!(
            RateLimiter::with_config(config, fake_store()),
            Err(ConfigError::InvalidValue {
                field: "window_secs",
                ..
            })
        ));
    }

    #[test]
    fn with_config_rejects_enabled_zero_max_attempts() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 0,
            ..RateLimitConfig::default()
        };
        assert!(matches!(
            RateLimiter::with_config(config, fake_store()),
            Err(ConfigError::InvalidValue {
                field: "max_attempts",
                ..
            })
        ));
    }

    #[test]
    fn with_config_accepts_disabled_zeroed_and_valid_default() {
        let disabled = RateLimitConfig {
            enabled: false,
            max_attempts: 0,
            window_secs: 0,
            login_cooldown_secs: 0,
        };
        assert!(RateLimiter::with_config(disabled, fake_store()).is_ok());
        assert!(RateLimiter::with_config(RateLimitConfig::default(), fake_store()).is_ok());
    }

    #[tokio::test]
    async fn test_rate_limit_allow() {
        let limiter = limiter();
        let key = "test_allow";
        let window = Duration::from_secs(60);

        for _ in 0..5 {
            assert!(limiter.allow(key, 5, window).await);
        }
        assert!(!limiter.allow(key, 5, window).await);
    }

    #[tokio::test]
    async fn test_rate_limit_block() {
        let limiter = limiter();
        let key = "test_block";
        let window = Duration::from_secs(60);

        for _ in 0..3 {
            assert!(limiter.allow(key, 3, window).await);
        }
        assert!(!limiter.allow(key, 3, window).await);
        assert!(!limiter.allow(key, 3, window).await);
    }

    #[tokio::test]
    async fn test_rate_limit_reset() {
        let limiter = limiter();
        let key = "test_reset";
        let window = Duration::from_secs(60);

        for _ in 0..2 {
            assert!(limiter.allow(key, 2, window).await);
        }
        assert!(!limiter.allow(key, 2, window).await);

        limiter.reset(key).await.expect("store call");
        assert!(limiter.allow(key, 2, window).await);
    }

    #[tokio::test]
    async fn test_rate_limit_cleanup() {
        let limiter = limiter();
        let key = "test_cleanup";
        assert!(limiter.allow(key, 5, Duration::from_millis(1)).await);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let deleted = limiter
            .cleanup(Duration::from_millis(5))
            .await
            .expect("cleanup");
        assert_eq!(deleted, 1);
    }

    #[tokio::test]
    async fn test_rate_limit_key_format() {
        assert_eq!(
            rate_limit_key("1.2.3.4", "user@test.com"),
            "1.2.3.4|user@test.com"
        );
    }

    #[tokio::test]
    async fn test_rate_limit_key_empty_account() {
        assert_eq!(rate_limit_key("1.2.3.4", ""), "1.2.3.4|");
    }

    #[tokio::test]
    async fn test_check_rate_limit_disabled() {
        let config = RateLimitConfig {
            enabled: false,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);
        assert!(limiter.check_rate_limit("k").await.is_ok());
        assert!(limiter.check_rate_limit("k").await.is_ok());
    }

    #[tokio::test]
    async fn test_check_rate_limit_cooldown() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 2,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);
        assert!(limiter.check_rate_limit("cooldown_key").await.is_ok());
        assert!(limiter.check_rate_limit("cooldown_key").await.is_ok());
        let err = limiter.check_rate_limit("cooldown_key").await.unwrap_err();
        assert_eq!(err.status_code(), http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn test_allow_respects_lockout_set_by_cooldown() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);
        assert!(limiter.check_rate_limit("shared_key").await.is_ok());
        // Triggers lockout cooldown
        assert!(limiter.check_rate_limit("shared_key").await.is_err());
        // allow() on same key must see lockout and reject
        assert!(
            !limiter
                .allow("shared_key", 10, Duration::from_secs(60))
                .await
        );
    }

    #[test]
    fn start_cleanup_task_does_not_panic_outside_tokio_runtime() {
        let limiter = Arc::new(limiter());
        limiter.start_cleanup_task(Duration::from_secs(60));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_hammer_admits_exactly_max() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 10,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);
        let mut handles = Vec::new();
        for _ in 0..10 {
            let limiter = limiter.clone();
            handles.push(tokio::spawn(async move {
                let mut admitted = 0u32;
                for _ in 0..20 {
                    if limiter.check_rate_limit("hammer_key").await.is_ok() {
                        admitted += 1;
                    }
                }
                admitted
            }));
        }
        let mut total = 0u32;
        for handle in handles {
            total += handle.await.expect("worker must not panic");
        }
        assert_eq!(total, 10);
    }

    #[tokio::test]
    async fn cleanup_task_exits_once_limiter_dropped() {
        let limiter = Arc::new(limiter());
        let weak = Arc::downgrade(&limiter);
        Arc::clone(&limiter).start_cleanup_task(Duration::from_millis(10));
        drop(limiter);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn test_rate_limit_dual_keying_independence() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 2,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);

        // IP limit exhaustion
        assert!(limiter.check_ip("192.168.1.1").await.is_ok());
        assert!(limiter.check_ip("192.168.1.1").await.is_ok());
        assert!(limiter.check_ip("192.168.1.1").await.is_err());

        // Different IP is unaffected
        assert!(limiter.check_ip("192.168.1.2").await.is_ok());

        // Account limit exhaustion
        assert!(limiter.check_account("victim@example.com").await.is_ok());
        assert!(limiter.check_account("victim@example.com").await.is_ok());
        assert!(limiter.check_account("victim@example.com").await.is_err());

        // Different account is unaffected
        assert!(limiter.check_account("other@example.com").await.is_ok());

        // check_dual checks IP first then account
        // 192.168.1.1 is already exhausted -> rejects at IP stage
        assert!(
            limiter
                .check_dual("192.168.1.1", "fresh@example.com")
                .await
                .is_err()
        );
        // 192.168.1.3 has capacity, but victim@example.com is exhausted -> rejects at account stage
        assert!(
            limiter
                .check_dual("192.168.1.3", "victim@example.com")
                .await
                .is_err()
        );
        // 192.168.1.3 and fresh@example.com both have capacity -> ok
        assert!(
            limiter
                .check_dual("192.168.1.3", "fresh@example.com")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_rate_limit_reset_account_leaves_ip_intact() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);

        let ip = "10.0.0.1";
        let email = "user@example.com";

        assert!(limiter.check_dual(ip, email).await.is_ok());
        // Both IP and account now tripped
        assert!(limiter.check_ip(ip).await.is_err());
        assert!(limiter.check_account(email).await.is_err());

        // Invariant: reset_account ONLY resets account, NEVER IP
        limiter.reset_account(email).await.expect("store call");
        assert!(limiter.check_account(email).await.is_ok());
        assert!(limiter.check_ip(ip).await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limit_max_entries_evicts_soonest_expiring() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with_capacity(config, 2);

        // 2.2.2.2 inserted first (soonest expiry), then 1.1.1.1 four times.
        assert!(limiter.check_ip("2.2.2.2").await.is_ok());
        for _ in 0..4 {
            assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        }

        // New key at capacity is admitted by evicting the soonest-expiring
        // unlocked row (2.2.2.2), not rejected.
        assert!(limiter.check_ip("3.3.3.3").await.is_ok());

        // 1.1.1.1 survived with its 4 attempts: one more admits (5th),
        // the next trips. A restarted counter would admit 4 more.
        assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        assert!(limiter.check_ip("1.1.1.1").await.is_err());

        // 2.2.2.2 was evicted: its counter restarted at zero, so a full
        // fresh budget of 5 admits before tripping.
        for _ in 0..5 {
            assert!(limiter.check_ip("2.2.2.2").await.is_ok());
        }
        assert!(limiter.check_ip("2.2.2.2").await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limit_cooldown_secs_accessor() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 750,
        };
        let limiter = limiter_with(config);
        assert_eq!(limiter.cooldown_secs(), 750);
    }

    #[tokio::test]
    async fn test_rate_limit_inband_reclamation_on_capacity_saturation() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with_capacity(config, 2);

        // Fill capacity to maximum (2 entries)
        assert!(limiter.allow("temp1", 5, Duration::from_millis(5)).await);
        assert!(limiter.allow("temp2", 5, Duration::from_millis(5)).await);

        // Sleep to let temp1 and temp2 expire
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Third entry must trigger in-band reclamation and succeed without manual cleanup()
        assert!(limiter.allow("temp3", 5, Duration::from_millis(5)).await);
    }

    #[tokio::test]
    async fn dual_both_keys_survive_at_cap2_after_evicting_filler() {
        // The atomic dual evicts excluding both incoming keys, so the
        // filler is the victim and both charges survive at cap=2.
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with_capacity(config, 2);

        assert!(limiter.allow("filler", 5, Duration::from_secs(5)).await);
        assert!(
            limiter
                .check_dual("192.0.2.1", "victim@example.com")
                .await
                .is_ok()
        );
        for _ in 0..4 {
            assert!(limiter.check_ip("192.0.2.1").await.is_ok());
        }
        assert!(limiter.check_ip("192.0.2.1").await.is_err());
    }
    #[tokio::test]
    async fn test_rate_limit_remaining_cooldown_accuracy() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 300,
        };
        let limiter = limiter_with(config);

        assert!(limiter.check_rate_limit("cd_test").await.is_ok());
        assert_eq!(
            limiter
                .remaining_cooldown("cd_test")
                .await
                .expect("cooldown"),
            None
        );

        // Tripping rate limit activates lockout
        assert!(limiter.check_rate_limit("cd_test").await.is_err());
        let remaining = limiter
            .remaining_cooldown("cd_test")
            .await
            .expect("cooldown");
        let secs = remaining.expect("locked out");
        assert!((298..=300).contains(&secs));
    }

    #[tokio::test]
    async fn test_rate_limit_account_key_bounded() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);

        // Huge 100k string
        let massive_email = "a".repeat(100_000);
        assert!(limiter.check_account(&massive_email).await.is_ok());
        // Same bounded key is reused: the massive and truncated inputs
        // share one budget, so the fifth attempt trips.
        assert_eq!(
            RateLimiter::format_account_key("account", &massive_email).len(),
            "account:".len() + 255
        );
    }

    #[tokio::test]
    async fn test_rate_limit_password_reset_independent_budget() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 300,
        };
        let limiter = limiter_with(config);

        let email = "victim@example.com";
        // Trip login account lockout
        assert!(limiter.check_account(email).await.is_ok());
        assert!(limiter.check_account(email).await.is_err());

        // Password reset budget must remain independent and accessible
        assert!(
            limiter
                .check_password_reset("198.51.100.1", email)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_rate_limit_verification_resend_independent_budget() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 1,
            window_secs: 60,
            login_cooldown_secs: 300,
        };
        let limiter = limiter_with(config);

        let email = "victim@example.com";
        // Exhaust the resend budget: the second call is rejected.
        assert!(
            limiter
                .check_verification_resend("198.51.100.1", email)
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_verification_resend("198.51.100.1", email)
                .await
                .is_err()
        );

        // Reset and login budgets stay independent of the exhausted resend budget.
        assert!(
            limiter
                .check_password_reset("203.0.113.9", email)
                .await
                .is_ok()
        );
        assert!(limiter.check_account(email).await.is_ok());
    }

    #[tokio::test]
    async fn test_truncate_utf8_respects_char_boundaries() {
        // Multi-byte unicode: 4-byte crab emoji 🦀
        let s = "a".repeat(254) + "🦀";
        let truncated = truncate_utf8(&s, 255);
        assert_eq!(truncated.len(), 254);
        assert_eq!(truncated, &"a".repeat(254));

        // 3-byte Japanese character '日'
        let s2 = "b".repeat(253) + "日";
        let truncated2 = truncate_utf8(&s2, 255);
        assert_eq!(truncated2.len(), 253);

        // 2-byte accented character 'é'
        let s3 = "c".repeat(254) + "é";
        let truncated3 = truncate_utf8(&s3, 255);
        assert_eq!(truncated3.len(), 254);
    }

    #[tokio::test]
    async fn test_rate_limit_unicode_email_does_not_panic() {
        let limiter = limiter();
        let unicode_email = format!("{}\u{1F980}@example.com", "u".repeat(254));
        assert!(limiter.check_account(&unicode_email).await.is_ok());
        assert!(
            limiter
                .check_dual("127.0.0.1", &unicode_email)
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_password_reset("127.0.0.1", &unicode_email)
                .await
                .is_ok()
        );
        limiter
            .reset_account(&unicode_email)
            .await
            .expect("store call");
    }

    #[tokio::test]
    async fn test_occupied_key_admission_at_full_capacity() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with_capacity(config, 2);

        assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        assert!(limiter.check_ip("2.2.2.2").await.is_ok());

        // Existing keys are exempt from capacity entirely.
        for _ in 0..3 {
            assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        }

        // A new key at capacity is admitted by evicting the
        // soonest-expiring unlocked row (2.2.2.2: 1 attempt at insertion).
        assert!(limiter.check_ip("3.3.3.3").await.is_ok());
        // 1.1.1.1 kept its 4 attempts: one more admits, the next trips.
        assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        assert!(limiter.check_ip("1.1.1.1").await.is_err());
    }

    #[tokio::test]
    async fn test_retry_after_fractional_ceiling() {
        let store = InMemorySharedStateStore::new();
        let limiter = RateLimiter::with_config(
            RateLimitConfig {
                enabled: true,
                max_attempts: 5,
                window_secs: 60,
                login_cooldown_secs: 60,
            },
            Arc::new(store.clone()),
        )
        .expect("valid rate limit config");
        // Seed a 1.8s lockout directly; the limiter must ceil it to 2s.
        let seeded = store
            .record_rate_hit(
                "ip:192.0.2.77",
                Duration::from_secs(60),
                0,
                Some(Duration::from_millis(1800)),
                100,
            )
            .await
            .expect("seed lockout");
        assert!(matches!(
            seeded,
            RateHitOutcome::Lockout {
                retry_after_secs: 2,
                ..
            }
        ));
        let rejection = limiter
            .check_ip("192.0.2.77")
            .await
            .expect_err("locked out");
        assert_eq!(rejection, RateLimitRejection::Lockout(2));
    }

    #[tokio::test]
    async fn dual_capacity_failure_persists_neither_key() {
        // At cap=1 with the only slot locked, the atomic dual cannot
        // admit either new key: nothing is persisted for either.
        let store = InMemorySharedStateStore::new();
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = RateLimiter::with_config_and_capacity(config, 1, Arc::new(store.clone()))
            .expect("valid rate limit config");
        store
            .record_rate_hit(
                "ip:192.0.2.99",
                Duration::from_secs(60),
                0,
                Some(Duration::from_secs(300)),
                1,
            )
            .await
            .expect("seed locked slot");

        let res = limiter.check_dual("192.0.2.1", "victim@example.com").await;
        assert_eq!(res.unwrap_err(), RateLimitRejection::CapacityExhausted);
        // Neither key persisted: each is a fresh insertion afterwards.
        assert_eq!(
            store
                .record_rate_hit("ip:192.0.2.1", Duration::from_secs(60), 5, None, 10)
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert_eq!(
            store
                .record_rate_hit(
                    "account:victim@example.com",
                    Duration::from_secs(60),
                    5,
                    None,
                    10
                )
                .await
                .unwrap(),
            RateHitOutcome::Admitted {
                newly_inserted: true
            }
        );
        assert!(matches!(
            limiter.check_ip("192.0.2.99").await.unwrap_err(),
            RateLimitRejection::Lockout(_)
        ));
    }
    #[tokio::test]
    async fn test_reclaim_preserves_explicit_duration_zero() {
        let limiter = limiter_with_capacity(RateLimitConfig::default(), 1);
        assert!(limiter.allow("a", 1, Duration::ZERO).await);
        assert!(limiter.allow("b", 1, Duration::ZERO).await);
    }

    #[tokio::test]
    async fn test_shared_ip_budget_across_login_and_password_reset() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 2,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);
        let ip = "198.51.100.99";

        // Consume 1 attempt via check_dual (login)
        assert!(limiter.check_dual(ip, "user1@example.com").await.is_ok());

        // Consume 2nd attempt via check_password_reset (reset)
        assert!(
            limiter
                .check_password_reset(ip, "user2@example.com")
                .await
                .is_ok()
        );

        // 3rd attempt from same IP is locked out across both endpoints
        assert!(limiter.check_dual(ip, "user3@example.com").await.is_err());
        assert!(
            limiter
                .check_password_reset(ip, "user4@example.com")
                .await
                .is_err()
        );
    }

    fn totp_test_config() -> TotpConfig {
        TotpConfig {
            rate_limit_ip_max_attempts: 3,
            rate_limit_user_max_attempts: 2,
            rate_limit_window_secs: 60,
            ..TotpConfig::default()
        }
    }

    #[tokio::test]
    async fn totp_ip_limit_keys_are_bounded_and_disjoint() {
        let limiter = limiter();
        let totp = totp_test_config();
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.7", &totp)
                .await
                .is_ok()
        );

        // Phase 5 IP budget untouched by the TOTP dimension: it still
        // admits its full configured budget, while the TOTP budget
        // trips at its own max of 3 total.
        assert!(limiter.check_ip("198.51.100.7").await.is_ok());
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.7", &totp)
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.7", &totp)
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.7", &totp)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn totp_ip_limit_trips_at_configured_max() {
        let limiter = limiter();
        let totp = totp_test_config();
        for _ in 0..3 {
            assert!(
                limiter
                    .check_totp_ip_limit("198.51.100.8", &totp)
                    .await
                    .is_ok()
            );
        }
        let rejection = limiter
            .check_totp_ip_limit("198.51.100.8", &totp)
            .await
            .expect_err("the IP budget must trip");
        assert!(matches!(rejection, RateLimitRejection::Exceeded(_)));
        // Another IP still has its own budget.
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.9", &totp)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn totp_user_limit_is_per_user_and_independent_of_ip() {
        let limiter = limiter();
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();
        let other = uuid::Uuid::new_v4();

        for _ in 0..2 {
            assert!(limiter.check_totp_user_limit(user, &totp).await.is_ok());
        }
        let rejection = limiter
            .check_totp_user_limit(user, &totp)
            .await
            .expect_err("the user budget must trip");
        assert!(matches!(rejection, RateLimitRejection::Exceeded(_)));
        // A different user is unaffected, and no IP key was consumed by user checks.
        assert!(limiter.check_totp_user_limit(other, &totp).await.is_ok());
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.30", &totp)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn window_rejection_reports_its_own_remaining_time_after_the_key_is_reclaimed() {
        let limiter = limiter();
        let totp = totp_test_config();
        let ip = "198.51.100.13";
        for _ in 0..3 {
            assert!(limiter.check_totp_ip_limit(ip, &totp).await.is_ok());
        }
        let rejection = limiter
            .check_totp_ip_limit(ip, &totp)
            .await
            .expect_err("the IP budget must trip");
        let advertised = rejection
            .retry_after()
            .expect("a window rejection advertises its reopening instant");
        assert!((59..=60).contains(&advertised));

        // Reclaim the slot and let a different request claim the same key with a shorter
        // window: the snapshot rejection must keep its own advertised value.
        limiter
            .reset(&RateLimiter::totp_ip_key(ip))
            .await
            .expect("store call");
        assert!(
            limiter
                .allow(&RateLimiter::totp_ip_key(ip), 5, Duration::from_secs(5))
                .await
        );
        assert_eq!(rejection.retry_after(), Some(advertised));
    }

    #[tokio::test]
    async fn capacity_rejection_has_no_retry_after() {
        // Genuine exhaustion requires every row locked (eviction never
        // launders a lockout): seed the only slot locked via the store.
        let store = InMemorySharedStateStore::new();
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 5,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = RateLimiter::with_config_and_capacity(config, 1, Arc::new(store.clone()))
            .expect("valid rate limit config");
        store
            .record_rate_hit(
                "ip:192.0.2.10",
                Duration::from_secs(60),
                0,
                Some(Duration::from_secs(300)),
                1,
            )
            .await
            .expect("seed locked slot");

        let rejection = limiter
            .check_totp_ip_limit("192.0.2.11", &totp_test_config())
            .await
            .expect_err("capacity must reject a key that was never admitted");
        assert_eq!(rejection, RateLimitRejection::CapacityExhausted);
        assert_eq!(rejection.retry_after(), None);
    }

    #[tokio::test]
    async fn failed_account_attempt_charges_without_gating_fresh_ip() {
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 2,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter = limiter_with(config);

        // Failures from many distinct IPs all charge the one account row.
        for _ in 0..2 {
            assert!(
                limiter
                    .record_failed_account_attempt("victim@example.com")
                    .await
                    .is_ok()
            );
        }
        // Third failure charge trips the account budget (result is for
        // logging only; callers must not gate the response on it).
        assert!(
            limiter
                .record_failed_account_attempt("victim@example.com")
                .await
                .is_err()
        );
        assert!(
            limiter.check_account("victim@example.com").await.is_err(),
            "account row itself is locked after repeated failures"
        );

        // A fresh IP is unaffected: its own budget still admits, which is
        // what lets the victim's correct login through from a new IP.
        assert!(limiter.check_ip("198.51.100.50").await.is_ok());
        assert!(limiter.check_ip("198.51.100.50").await.is_ok());

        // Reset-on-success lifecycle is unchanged.
        limiter
            .reset_account("victim@example.com")
            .await
            .expect("store call");
        assert!(
            limiter
                .record_failed_account_attempt("victim@example.com")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn totp_dimensions_do_not_consume_each_other() {
        let limiter = limiter();
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();

        for _ in 0..3 {
            assert!(
                limiter
                    .check_totp_ip_limit("198.51.100.12", &totp)
                    .await
                    .is_ok()
            );
        }
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.12", &totp)
                .await
                .is_err()
        );

        // The IP trip must leave the user dimension's full budget intact.
        for _ in 0..2 {
            assert!(limiter.check_totp_user_limit(user, &totp).await.is_ok());
        }
        assert!(limiter.check_totp_user_limit(user, &totp).await.is_err());
    }

    #[tokio::test]
    async fn enrollment_limits_key_separately_from_verification() {
        let limiter = limiter();
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();
        let ip = "198.51.100.20";

        for _ in 0..3 {
            assert!(limiter.check_totp_enroll_ip_limit(ip, &totp).await.is_ok());
        }
        assert!(limiter.check_totp_enroll_ip_limit(ip, &totp).await.is_err());
        // Enrollment must not spend the verification IP budget (proven below).

        for _ in 0..2 {
            assert!(
                limiter
                    .check_totp_enroll_user_limit(user, &totp)
                    .await
                    .is_ok()
            );
        }
        assert!(
            limiter
                .check_totp_enroll_user_limit(user, &totp)
                .await
                .is_err()
        );

        // Both verification dimensions keep their full budget after enrollment trips.
        for _ in 0..3 {
            assert!(limiter.check_totp_ip_limit(ip, &totp).await.is_ok());
        }
        for _ in 0..2 {
            assert!(limiter.check_totp_user_limit(user, &totp).await.is_ok());
        }
    }

    #[tokio::test]
    async fn confirmation_limits_key_separately_from_enrollment() {
        let limiter = limiter();
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();
        let ip = "198.51.100.21";

        for _ in 0..3 {
            assert!(limiter.check_totp_confirm_ip_limit(ip, &totp).await.is_ok());
        }
        assert!(
            limiter
                .check_totp_confirm_ip_limit(ip, &totp)
                .await
                .is_err()
        );
        // Confirmation must not spend the enrollment IP budget (proven below).

        for _ in 0..2 {
            assert!(
                limiter
                    .check_totp_confirm_user_limit(user, &totp)
                    .await
                    .is_ok()
            );
        }
        assert!(
            limiter
                .check_totp_confirm_user_limit(user, &totp)
                .await
                .is_err()
        );

        // Both enrollment and verification keep their full budget after confirmation trips.
        for _ in 0..3 {
            assert!(limiter.check_totp_enroll_ip_limit(ip, &totp).await.is_ok());
            assert!(limiter.check_totp_ip_limit(ip, &totp).await.is_ok());
        }
        for _ in 0..2 {
            assert!(
                limiter
                    .check_totp_enroll_user_limit(user, &totp)
                    .await
                    .is_ok()
            );
            assert!(limiter.check_totp_user_limit(user, &totp).await.is_ok());
        }
    }

    #[tokio::test]
    async fn totp_limits_ignore_the_phase5_enabled_switch() {
        let limiter = limiter_with(RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        });
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();

        for _ in 0..3 {
            assert!(
                limiter
                    .check_totp_ip_limit("198.51.100.10", &totp)
                    .await
                    .is_ok()
            );
        }
        assert!(
            limiter
                .check_totp_ip_limit("198.51.100.10", &totp)
                .await
                .is_err(),
            "TOTP IP limit must hold while Phase 5 limits are disabled"
        );

        for _ in 0..2 {
            assert!(limiter.check_totp_user_limit(user, &totp).await.is_ok());
        }
        assert!(
            limiter.check_totp_user_limit(user, &totp).await.is_err(),
            "TOTP user limit must hold while Phase 5 limits are disabled"
        );
    }

    #[tokio::test]
    async fn disabled_config_never_touches_store() {
        let store = InMemorySharedStateStore::new();
        store.set_inject_error(true);
        let limiter = RateLimiter::with_config(
            RateLimitConfig {
                enabled: false,
                max_attempts: 1,
                window_secs: 60,
                login_cooldown_secs: 60,
            },
            Arc::new(store),
        )
        .expect("valid rate limit config");
        assert!(limiter.check_rate_limit("k").await.is_ok());
        assert!(limiter.check_ip("1.1.1.1").await.is_ok());
        assert!(limiter.check_account("a@example.com").await.is_ok());
        assert!(
            limiter
                .record_failed_account_attempt("a@example.com")
                .await
                .is_ok()
        );
        assert!(limiter.check_dual("1.1.1.1", "a@example.com").await.is_ok());
        assert!(
            limiter
                .check_password_reset("1.1.1.1", "a@example.com")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn enabled_store_error_rejects_every_check_method() {
        let store = InMemorySharedStateStore::new();
        store.set_inject_error(true);
        let limiter = RateLimiter::with_config(
            RateLimitConfig {
                enabled: true,
                max_attempts: 5,
                window_secs: 60,
                login_cooldown_secs: 60,
            },
            Arc::new(store),
        )
        .expect("valid rate limit config");
        let totp = totp_test_config();
        let user = uuid::Uuid::new_v4();

        let err = limiter.check_rate_limit("k").await.unwrap_err();
        assert!(matches!(err, AppError::RateLimitExceeded));
        assert_eq!(err.status_code(), http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.error_code(), ErrorCode::RateLimitExceeded);
        assert!(!limiter.allow("k", 5, Duration::from_secs(60)).await);

        let rejections = vec![
            limiter.check_ip("1.1.1.1").await.unwrap_err(),
            limiter.check_account("a@example.com").await.unwrap_err(),
            limiter
                .record_failed_account_attempt("a@example.com")
                .await
                .unwrap_err(),
            limiter
                .check_totp_ip_limit("1.1.1.1", &totp)
                .await
                .unwrap_err(),
            limiter
                .check_totp_user_limit(user, &totp)
                .await
                .unwrap_err(),
            limiter
                .check_totp_enroll_ip_limit("1.1.1.1", &totp)
                .await
                .unwrap_err(),
            limiter
                .check_totp_enroll_user_limit(user, &totp)
                .await
                .unwrap_err(),
            limiter
                .check_totp_confirm_ip_limit("1.1.1.1", &totp)
                .await
                .unwrap_err(),
            limiter
                .check_totp_confirm_user_limit(user, &totp)
                .await
                .unwrap_err(),
            limiter
                .check_dual("1.1.1.1", "a@example.com")
                .await
                .unwrap_err(),
            limiter
                .check_password_reset("1.1.1.1", "a@example.com")
                .await
                .unwrap_err(),
        ];
        for rejection in rejections {
            assert_eq!(rejection, RateLimitRejection::StoreUnavailable);
            assert_eq!(rejection.status_code(), http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(rejection.error_code(), ErrorCode::RateLimitExceeded);
            assert_eq!(rejection.retry_after(), None);
        }
        assert_eq!(
            RateLimitRejection::StoreUnavailable.to_string(),
            "rate limiter store unavailable"
        );
    }

    // Logic-level only: two limiter objects over one fake instance share a
    // budget. Database atomicity is proven by the cross-instance contract
    // tests in tests/store_integration_tests.rs, never by this fake.
    #[tokio::test]
    async fn two_limiters_one_shared_fake_share_budget() {
        let store = InMemorySharedStateStore::new();
        let config = RateLimitConfig {
            enabled: true,
            max_attempts: 2,
            window_secs: 60,
            login_cooldown_secs: 60,
        };
        let limiter_a = RateLimiter::with_config(config.clone(), Arc::new(store.clone()))
            .expect("valid rate limit config");
        let limiter_b = RateLimiter::with_config(config, Arc::new(store.clone()))
            .expect("valid rate limit config");
        let key = "pair|shared";
        let window = Duration::from_secs(60);

        assert!(limiter_a.allow(key, 2, window).await);
        assert!(limiter_a.allow(key, 2, window).await);
        assert!(!limiter_b.allow(key, 2, window).await);
        assert!(!limiter_a.allow(key, 2, window).await);

        limiter_b
            .reset(key)
            .await
            .expect("reset via second limiter");
        assert!(limiter_b.allow(key, 2, window).await);
    }

    #[tokio::test]
    async fn dual_store_error_maps_to_store_unavailable() {
        let store = InMemorySharedStateStore::new();
        store.set_inject_error(true);
        let limiter = RateLimiter::with_config(
            RateLimitConfig {
                enabled: true,
                max_attempts: 5,
                window_secs: 60,
                login_cooldown_secs: 60,
            },
            Arc::new(store),
        )
        .expect("valid rate limit config");
        assert_eq!(
            limiter
                .check_dual("192.0.2.1", "victim@example.com")
                .await
                .unwrap_err(),
            RateLimitRejection::StoreUnavailable
        );
        assert_eq!(
            limiter
                .check_password_reset("192.0.2.1", "victim@example.com")
                .await
                .unwrap_err(),
            RateLimitRejection::StoreUnavailable
        );
    }
}
