//! Argon2id password hashing and constant-time verification.
//!
//! Parameters are driven by `AppConfig` (defaults: m=65536 KiB, t=3, p=4) per RFC 9106 §4.

use argon2::{
    Argon2, Params, Version,
    password_hash::{
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
        rand_core::{OsRng, RngCore},
    },
};

use crate::{config::AppConfig, error::AppError};

/// Hash `password` using Argon2id with parameters from `config`.
///
/// Returns a PHC string (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
/// Salt is 16-byte random per-call via `OsRng`. Output tag length is 32 bytes.
pub fn hash_password(password: &str, config: &AppConfig) -> Result<String, AppError> {
    hash_password_with_params(
        password,
        config.argon2_m_cost,
        config.argon2_t_cost,
        config.argon2_p_cost,
    )
}

/// Hash `password` using Argon2id with caller-supplied parameters.
pub(crate) fn hash_password_with_params(
    password: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String, AppError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).map_err(|err| {
        tracing::error!(
            error = %err,
            m_cost,
            t_cost,
            p_cost,
            "invalid Argon2 parameters"
        );
        AppError::Internal
    })?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| {
            tracing::error!(error = %err, "failed to hash password with Argon2");
            AppError::Internal
        })?;
    Ok(hash.to_string())
}

/// Verify `password` against an existing PHC string in constant time.
///
/// NOTE parameter order: `(password, phc_hash)`.
/// Returns `Ok(true)` on match, `Ok(false)` on mismatch, and `Err(AppError::Internal)`
/// on a malformed PHC string.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|err| {
        tracing::error!(error = %err, "failed to parse PHC password hash");
        AppError::Internal
    })?;
    let result = Argon2::default().verify_password(password.as_bytes(), &parsed);
    match result {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(err) => {
            tracing::error!(
                error = %err,
                "Argon2 password verification failed with internal error"
            );
            Err(AppError::Internal)
        }
    }
}

/// Whether `phc_hash` was produced with parameters other than `config`'s.
///
/// A stored hash always verifies at the cost encoded in its own PHC string while
/// the login-miss dummy runs at the configured cost, so a mismatch is a timing
/// asymmetry until the hash is rehashed on the next successful login.
pub fn needs_rehash(phc_hash: &str, config: &AppConfig) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|err| {
        tracing::error!(error = %err, "failed to parse PHC password hash");
        AppError::Internal
    })?;
    let params = Params::try_from(&parsed).map_err(|err| {
        tracing::error!(error = %err, "failed to read Argon2 parameters from PHC hash");
        AppError::Internal
    })?;
    Ok(params.m_cost() != config.argon2_m_cost
        || params.t_cost() != config.argon2_t_cost
        || params.p_cost() != config.argon2_p_cost)
}

/// Pre-compute a dummy PHC hash for constant-time anti-enumeration on login miss.
///
/// # Security Invariants
/// - **Parameter Parity**: Must strictly match the `m_cost`, `t_cost`, and `p_cost` parameters
///   from `AppConfig`. Delegates directly to [`hash_password`] to ensure identical memory, time,
///   and parallelism costs so verification timing is indistinguishable from real password hashes.
/// - **Entropy**: Uses a 32-byte CSPRNG random secret (`OsRng`) and a fresh random 16-byte salt
///   per call, preventing precomputation or rainbow table shortcuts.
/// - **Lifecycle**: Must be regenerated whenever `AppConfig` Argon2 parameters are updated.
///
/// Guarantee and residual: this matches a stored hash at the *current* parameters.
/// A hash from an older generation verifies at its own cost until it is rehashed on
/// the next successful login ([`needs_rehash`]); during that migration window the
/// unknown-account dummy and the stored row can differ in cost. Exact parity across
/// coexisting generations would require paying every generation's cost per login.
pub fn generate_dummy_hash(config: &AppConfig) -> Result<String, AppError> {
    let mut dummy_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut dummy_bytes);
    let mut dummy_secret = hex::encode(dummy_bytes);
    super::zeroize_bytes(&mut dummy_bytes);
    let result = hash_password(&dummy_secret, config);
    // SAFETY: zero bytes are valid UTF-8, so the string stays well-formed.
    super::zeroize_bytes(unsafe { dummy_secret.as_mut_vec() });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Discarding global subscriber that reports maximum interest.
    struct DiscardSubscriber;

    impl tracing::Subscriber for DiscardSubscriber {
        fn register_callsite(
            &self,
            metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            if metadata.level() <= &tracing::Level::DEBUG {
                tracing::subscriber::Interest::always()
            } else {
                tracing::subscriber::Interest::never()
            }
        }

        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.level() <= &tracing::Level::DEBUG
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::DEBUG)
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(0xDEAD)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Keeps `get_global` from being `NoSubscriber`, so a callsite first reached on a
    /// subscriber-less thread is not cached as `Interest::never()` for the whole process.
    ///
    /// Mirrors `tests/common/mod.rs::install_global_log_sink`, which this test target cannot import.
    fn install_global_log_sink() {
        static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(DiscardSubscriber);
            tracing::callsite::rebuild_interest_cache();
        });
    }

    #[test]
    fn hash_produces_phc_string_with_correct_params() {
        let config = AppConfig::default();
        let hash = hash_password("correct-horse-battery-staple", &config).unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "PHC: {hash}"
        );
    }

    #[test]
    fn verify_correct_password_returns_true() {
        let config = AppConfig::default();
        let pw = "correct-horse-battery-staple";
        let hash = hash_password(pw, &config).unwrap();
        assert!(verify_password(pw, &hash).unwrap());
    }

    #[test]
    fn verify_wrong_password_returns_false() {
        let config = AppConfig::default();
        let hash = hash_password("correct-horse-battery-staple", &config).unwrap();
        assert!(!verify_password("wrong-password", &hash).unwrap());
    }

    #[test]
    fn verify_malformed_phc_returns_error() {
        assert!(verify_password("password", "not-a-valid-phc").is_err());
    }

    #[test]
    fn two_hashes_of_same_password_differ_salts() {
        let config = AppConfig::default();
        let pw = "correct-horse-battery-staple";
        let h1 = hash_password(pw, &config).unwrap();
        let h2 = hash_password(pw, &config).unwrap();
        assert_ne!(h1, h2, "each call must use a fresh random salt");
    }

    #[test]
    fn hash_with_params_uses_supplied_params() {
        let hash = hash_password_with_params("pw", 19456, 2, 1).unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "PHC: {hash}"
        );
    }

    #[test]
    fn dummy_hash_has_configured_parameters() {
        let config = AppConfig::default();
        let dummy = generate_dummy_hash(&config).unwrap();
        assert!(
            dummy.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "Dummy PHC: {dummy}"
        );
    }

    #[test]
    fn dummy_hash_preserves_custom_parameters() {
        let config = AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
            ..Default::default()
        };
        let dummy = generate_dummy_hash(&config).unwrap();
        assert!(
            dummy.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "Dummy PHC: {dummy}"
        );
    }

    #[test]
    fn accepts_multibyte_unicode_password() {
        let config = AppConfig::default();
        let pw = "🔐🔑🗝️🔒🔓🛡️⚔️🏰";
        let hash = hash_password(pw, &config).unwrap();
        assert!(verify_password(pw, &hash).unwrap());
    }

    #[test]
    fn hash_password_with_invalid_params_fails() {
        assert!(matches!(
            hash_password_with_params("pw", 1, 3, 4),
            Err(AppError::Internal)
        ));
        assert!(matches!(
            hash_password_with_params("pw", 65536, 0, 4),
            Err(AppError::Internal)
        ));
        assert!(matches!(
            hash_password_with_params("pw", 65536, 3, 0),
            Err(AppError::Internal)
        ));
    }

    #[test]
    fn verify_password_with_empty_or_unsupported_phc_fails() {
        assert!(matches!(verify_password("pw", ""), Err(AppError::Internal)));
        assert!(matches!(
            verify_password("pw", "$unknown$v=19$foo"),
            Err(AppError::Internal)
        ));
    }

    #[test]
    fn empty_password_hashes_and_verifies_correctly() {
        let config = AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            ..Default::default()
        };
        let hash = hash_password("", &config).unwrap();
        assert!(verify_password("", &hash).unwrap());
        assert!(!verify_password("non-empty", &hash).unwrap());
    }

    #[test]
    fn dummy_hash_mismatch_returns_false() {
        let config = AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            ..Default::default()
        };
        let dummy = generate_dummy_hash(&config).unwrap();
        assert!(!verify_password("wrong-password", &dummy).unwrap());
    }

    #[test]
    fn dummy_hash_successive_calls_differ() {
        let config = AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            ..Default::default()
        };
        let h1 = generate_dummy_hash(&config).unwrap();
        let h2 = generate_dummy_hash(&config).unwrap();
        assert_ne!(h1, h2, "each call uses a fresh random secret and salt");
    }

    #[test]
    fn dummy_hash_invalid_params_returns_internal_error() {
        // m_cost=1 is below Argon2's minimum → Params::new fails → AppError::Internal
        let config = AppConfig {
            argon2_m_cost: 1,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            ..Default::default()
        };
        assert!(matches!(
            generate_dummy_hash(&config),
            Err(AppError::Internal)
        ));
    }

    #[test]
    fn verify_accepts_hash_from_different_params() {
        // Test-only fixture passwords, never production secrets.
        // codeql[rust/hard-coded-cryptographic-value]
        let hash = hash_password_with_params("cross-params-pw", 19456, 2, 1).unwrap();
        // codeql[rust/hard-coded-cryptographic-value]
        assert!(verify_password("cross-params-pw", &hash).unwrap());
        // codeql[rust/hard-coded-cryptographic-value]
        assert!(!verify_password("wrong-pw", &hash).unwrap());
    }

    #[test]
    fn needs_rehash_compares_phc_params_with_config() {
        let config = AppConfig {
            argon2_m_cost: 19456,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
            ..Default::default()
        };

        let password = format!("pw-{}", uuid::Uuid::new_v4());
        let matching = hash_password_with_params(&password, 19456, 2, 1).unwrap();
        assert!(!needs_rehash(&matching, &config).unwrap());

        let cheaper = hash_password_with_params(&password, 8192, 1, 1).unwrap();
        assert!(needs_rehash(&cheaper, &config).unwrap());

        let costlier = hash_password_with_params(&password, 32768, 2, 1).unwrap();
        assert!(needs_rehash(&costlier, &config).unwrap());

        assert!(needs_rehash("not-a-phc", &config).is_err());
    }

    #[test]
    fn concurrent_hashing_succeeds_with_unique_salts() {
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        (0..2)
                            .map(|_| {
                                // Test-only fixture password, never a production secret.
                                // codeql[rust/hard-coded-cryptographic-value]
                                hash_password_with_params("concurrent-pw", 19456, 1, 1)
                                    .expect("hash failed")
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut seen = std::collections::HashSet::new();
            for handle in handles {
                for hash in handle.join().expect("worker panicked") {
                    assert!(seen.insert(hash), "duplicate hash: salt reuse");
                }
            }
            assert_eq!(seen.len(), 4 * 2);
        });
    }

    #[test]
    fn error_paths_log_no_secret_material() {
        use std::io;
        use std::sync::{Arc, Mutex};

        install_global_log_sink();

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0
                    .lock()
                    .expect("log buffer poisoned")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let buffer = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt::Subscriber::builder()
            .with_writer({
                let buffer = Arc::clone(&buffer);
                move || Capture(Arc::clone(&buffer))
            })
            .finish();
        // Test-only canary value asserting secrets never reach logs; not a real credential.
        // codeql[rust/hard-coded-cryptographic-value]
        let secret = "super-secret-marker-9f3c";
        tracing::dispatcher::with_default(&tracing::dispatcher::Dispatch::new(subscriber), || {
            // Repairs callsites cached as `never` before the global sink existed.
            tracing::callsite::rebuild_interest_cache();
            let _ = verify_password(secret, "not-a-valid-phc");
            let _ = hash_password_with_params(secret, 1, 1, 1);
        });
        let logs = String::from_utf8(buffer.lock().expect("log buffer poisoned").clone())
            .expect("logs are UTF-8");
        assert!(!logs.is_empty(), "expected error logs to be captured");
        assert!(!logs.contains(secret), "error log leaked secret material");
    }
}
