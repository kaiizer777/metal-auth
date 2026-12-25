use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    config::AppConfig,
    crypto::blocklist::is_common_password,
    error::{AppError, AppResult},
};

pub use crate::db::models::{
    PasswordResetToken, PasswordResetToken as PasswordResetTokenRow, User, User as UserRow,
    VerificationToken, VerificationToken as VerificationTokenRow,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub created_at: DateTime<Utc>,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            email: user.email,
            email_verified: user.email_verified,
            created_at: user.created_at,
        }
    }
}

impl From<&User> for UserResponse {
    fn from(user: &User) -> Self {
        Self {
            id: user.id,
            email: user.email.clone(),
            email_verified: user.email_verified,
            created_at: user.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageResponse {
    pub message: String,
}

impl MessageResponse {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Successful login body, or the intermediate half-authenticated challenge.
///
/// Untagged so both variants keep their flat wire shape: normal logins keep
/// `{"user_id": ..., "token": ...}` byte-for-byte, while 2FA logins return
/// `{"two_factor_required": true, "challenge_token": ...}` with no session data.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum LoginResponse {
    Session {
        user_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        token: Option<String>,
    },
    TwoFactorRequired {
        two_factor_required: bool,
        challenge_token: String,
    },
}

impl std::fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session { user_id, token } => f
                .debug_struct("LoginResponse::Session")
                .field("user_id", user_id)
                .field("token", &token.as_ref().map(|_| "[redacted]"))
                .finish(),
            Self::TwoFactorRequired { .. } => f
                .debug_struct("LoginResponse::TwoFactorRequired")
                .field("challenge_token", &"[redacted]")
                .finish(),
        }
    }
}

impl LoginResponse {
    #[must_use]
    pub fn new(user_id: Uuid) -> Self {
        Self::Session {
            user_id,
            token: None,
        }
    }

    #[must_use]
    pub fn with_token(user_id: Uuid, token: impl Into<String>) -> Self {
        Self::Session {
            user_id,
            token: Some(token.into()),
        }
    }

    #[must_use]
    pub fn two_factor_required(challenge_token: impl Into<String>) -> Self {
        Self::TwoFactorRequired {
            two_factor_required: true,
            challenge_token: challenge_token.into(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SignupRequest {
    pub email: String,
    pub password: String,
}

// Manual `Debug`: never render the plaintext password into logs or traces.
impl std::fmt::Debug for SignupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignupRequest")
            .field("email", &self.email)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl SignupRequest {
    pub fn validate(&self, config: &AppConfig) -> AppResult<()> {
        validate_email(&self.email)?;
        validate_password(&self.password, config)?;
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

// Manual `Debug`: never render the plaintext password into logs or traces.
impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl LoginRequest {
    pub fn validate(&self) -> AppResult<()> {
        let email = self.email.trim();
        if email.is_empty() || self.password.is_empty() || self.password.len() > 1024 {
            return Err(AppError::InvalidCredentials);
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct VerifyEmailRequest {
    pub token: String,
}

// Manual `Debug`: the token is a single-use secret while live.
impl std::fmt::Debug for VerifyEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyEmailRequest")
            .field("token", &"[redacted]")
            .finish()
    }
}

impl VerifyEmailRequest {
    pub fn validate(&self) -> AppResult<()> {
        validate_token(&self.token)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ResendVerificationRequest {
    pub email: String,
}

impl ResendVerificationRequest {
    pub fn validate(&self) -> AppResult<()> {
        validate_email(&self.email)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PasswordResetRequest {
    pub email: String,
}

impl PasswordResetRequest {
    pub fn validate(&self) -> AppResult<()> {
        validate_email(&self.email)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PasswordResetConfirmRequest {
    pub token: String,
    pub new_password: String,
}

// Manual `Debug`: never render the token or the plaintext password.
impl std::fmt::Debug for PasswordResetConfirmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetConfirmRequest")
            .field("token", &"[redacted]")
            .field("new_password", &"[redacted]")
            .finish()
    }
}

impl PasswordResetConfirmRequest {
    pub fn validate(&self, config: &AppConfig) -> AppResult<()> {
        validate_token(&self.token)?;
        validate_password(&self.new_password, config)?;
        Ok(())
    }
}

/// Validates that a token is a 64-character lowercase or uppercase hexadecimal string.
pub fn validate_token(token: &str) -> AppResult<()> {
    if token.len() != 64 || !token.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(AppError::InvalidToken);
    }
    Ok(())
}

pub fn validate_email(email: &str) -> AppResult<()> {
    let trimmed = email.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(AppError::InvalidEmail);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::InvalidEmail);
    }
    let mut parts = trimmed.split('@');
    let local = parts.next().ok_or(AppError::InvalidEmail)?;
    let domain = parts.next().ok_or(AppError::InvalidEmail)?;
    if parts.next().is_some() {
        return Err(AppError::InvalidEmail);
    }
    if local.is_empty() || domain.is_empty() {
        return Err(AppError::InvalidEmail);
    }
    if domain.starts_with('.')
        || domain.ends_with('.')
        || !domain.contains('.')
        || domain.contains("..")
    {
        return Err(AppError::InvalidEmail);
    }
    Ok(())
}

pub fn validate_password(password: &str, config: &AppConfig) -> AppResult<()> {
    let count = password.chars().count();
    if count < config.password_min_len {
        return Err(AppError::PasswordTooShort);
    }
    if count > config.password_max_len {
        return Err(AppError::PasswordTooLong);
    }
    if is_common_password(password) {
        return Err(AppError::PasswordTooCommon);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> AppConfig {
        AppConfig {
            password_min_len: 8,
            password_max_len: 128,
            ..Default::default()
        }
    }

    #[test]
    fn test_user_response_serialization_excludes_password_hash() {
        let now = Utc::now();
        let user = User {
            id: Uuid::new_v4(),
            email: "alice@example.com".to_string(),
            password_hash: "$argon2id$v=19$m=65536,t=3,p=4$dummy_hash".to_string(),
            email_verified: true,
            created_at: now,
            updated_at: now,
        };

        let response = UserResponse::from(&user);
        let serialized = serde_json::to_string(&response).expect("serialization succeeds");
        assert!(!serialized.contains("password_hash"));
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("dummy_hash"));
    }

    #[test]
    fn test_signup_request_validation() {
        let config = test_config();

        // Valid
        let req = SignupRequest {
            email: "user@example.com".to_string(),
            password: "SecurePassword123!".to_string(),
        };
        assert!(req.validate(&config).is_ok());

        // Short password (< 8 chars)
        let req = SignupRequest {
            email: "user@example.com".to_string(),
            password: "short".to_string(),
        };
        assert!(matches!(
            req.validate(&config),
            Err(AppError::PasswordTooShort)
        ));

        // Long password (> 128 chars)
        let req = SignupRequest {
            email: "user@example.com".to_string(),
            password: "a".repeat(129),
        };
        assert!(matches!(
            req.validate(&config),
            Err(AppError::PasswordTooLong)
        ));

        // Common password
        let req = SignupRequest {
            email: "user@example.com".to_string(),
            password: "12345678".to_string(),
        };
        assert!(matches!(
            req.validate(&config),
            Err(AppError::PasswordTooCommon)
        ));

        // Invalid emails
        let invalid_emails = [
            "",
            "   ",
            "invalid",
            "@example.com",
            "user@",
            "user@example",
            "user@domain..com",
            "user@.domain.com",
            "user@domain.com.",
            "user@extra@domain.com",
            "user space@domain.com",
            "user\x00@domain.com",
        ];
        for email in invalid_emails {
            let req = SignupRequest {
                email: email.to_string(),
                password: "SecurePassword123!".to_string(),
            };
            assert!(
                matches!(req.validate(&config), Err(AppError::InvalidEmail)),
                "expected InvalidEmail for: {email}"
            );
        }

        let too_long_email = format!("{}@example.com", "a".repeat(245)); // 245 + 12 = 257 > 255
        let req = SignupRequest {
            email: too_long_email,
            password: "SecurePassword123!".to_string(),
        };
        assert!(matches!(req.validate(&config), Err(AppError::InvalidEmail)));
    }

    #[test]
    fn test_login_request_validation() {
        // Valid
        let req = LoginRequest {
            email: "user@example.com".to_string(),
            password: "any-password".to_string(),
        };
        assert!(req.validate().is_ok());

        // Empty email
        let req = LoginRequest {
            email: "".to_string(),
            password: "any-password".to_string(),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidCredentials)));

        // Whitespace email
        let req = LoginRequest {
            email: "   ".to_string(),
            password: "any-password".to_string(),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidCredentials)));

        // Empty password
        let req = LoginRequest {
            email: "user@example.com".to_string(),
            password: "".to_string(),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidCredentials)));

        // Password exceeds 1024 bytes (DoS defense)
        let req = LoginRequest {
            email: "user@example.com".to_string(),
            password: "a".repeat(1025),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidCredentials)));

        // Password exactly 1024 bytes is accepted
        let req = LoginRequest {
            email: "user@example.com".to_string(),
            password: "a".repeat(1024),
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn test_validate_token_helper() {
        assert!(validate_token(&"a".repeat(64)).is_ok());
        assert!(matches!(
            validate_token(&"a".repeat(63)),
            Err(AppError::InvalidToken)
        ));
        assert!(matches!(
            validate_token(&"a".repeat(65)),
            Err(AppError::InvalidToken)
        ));
        assert!(matches!(
            validate_token(&format!("{}z", "a".repeat(63))),
            Err(AppError::InvalidToken)
        ));
    }

    #[test]
    fn test_verify_email_request_validation() {
        // Valid 64-char hex
        let req = VerifyEmailRequest {
            token: "a".repeat(64),
        };
        assert!(req.validate().is_ok());

        // Short hex
        let req = VerifyEmailRequest {
            token: "a".repeat(63),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidToken)));

        // Long hex
        let req = VerifyEmailRequest {
            token: "a".repeat(65),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidToken)));

        // Non-hex chars
        let req = VerifyEmailRequest {
            token: format!("{}z", "a".repeat(63)),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidToken)));

        // Empty
        let req = VerifyEmailRequest {
            token: "".to_string(),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidToken)));

        // Whitespace-padded valid-length hex is rejected
        let req = VerifyEmailRequest {
            token: format!(" {} ", "a".repeat(62)),
        };
        assert!(matches!(req.validate(), Err(AppError::InvalidToken)));
    }

    #[test]
    fn test_password_reset_request_validation() {
        // Valid
        let req = PasswordResetRequest {
            email: "user@example.com".to_string(),
        };
        assert!(req.validate().is_ok());

        // Valid with whitespace (validate_email trims)
        let req = PasswordResetRequest {
            email: "  user@example.com  ".to_string(),
        };
        assert!(req.validate().is_ok());

        // Invalid emails
        let invalid_emails = [
            "",
            "   ",
            "invalid",
            "@example.com",
            "user@",
            "user@example",
        ];
        for email in invalid_emails {
            let req = PasswordResetRequest {
                email: email.to_string(),
            };
            assert!(
                matches!(req.validate(), Err(AppError::InvalidEmail)),
                "expected InvalidEmail for: {email}"
            );
        }
    }

    #[test]
    fn test_password_reset_confirm_request_validation() {
        let config = test_config();

        // Valid
        let req = PasswordResetConfirmRequest {
            token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            new_password: "FreshStrongPassword2026!".to_string(),
        };
        assert!(req.validate(&config).is_ok());

        // Whitespace-padded token is rejected
        let req = PasswordResetConfirmRequest {
            token: " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ".to_string(),
            new_password: "FreshStrongPassword2026!".to_string(),
        };
        assert!(matches!(req.validate(&config), Err(AppError::InvalidToken)));

        // Invalid token
        let req = PasswordResetConfirmRequest {
            token: "invalid-token".to_string(),
            new_password: "FreshStrongPassword2026!".to_string(),
        };
        assert!(matches!(req.validate(&config), Err(AppError::InvalidToken)));

        // Invalid password (too short)
        let req = PasswordResetConfirmRequest {
            token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            new_password: "short".to_string(),
        };
        assert!(matches!(
            req.validate(&config),
            Err(AppError::PasswordTooShort)
        ));
    }

    #[test]
    fn validate_email_accepts_exactly_255_chars() {
        // local(1) + '@'(1) + domain needs a dot: build to exactly 255 total
        // "a@" = 2 chars; remaining = 253 for domain "b<dot>c…"
        // Use pattern: local + '@' + label + '.' + tld, total == 255
        let local = "a".to_string(); // 1
        let label = "b".repeat(249); // 249
        let tld = "com"; // 3
        // total: 1 + 1('@') + 249 + 1('.') + 3 = 255
        let email = format!("{local}@{label}.{tld}");
        assert_eq!(email.len(), 255);
        assert!(
            validate_email(&email).is_ok(),
            "255-char email must be accepted"
        );
    }

    #[test]
    fn validate_email_rejects_consecutive_dots_in_domain() {
        assert!(matches!(
            validate_email("a@b..com"),
            Err(AppError::InvalidEmail)
        ));
    }

    #[test]
    fn test_unicode_password_code_point_counting() {
        let mut config = test_config();
        config.password_min_len = 8;
        config.password_max_len = 10;

        // 8 code points of 4-byte emojis (32 bytes in UTF-8, but 8 characters)
        let exact_8_codepoints = "🦀🔥✨🚀⭐💡🎉🌟";
        assert_eq!(exact_8_codepoints.chars().count(), 8);
        assert!(exact_8_codepoints.len() > 8); // UTF-8 byte length > 8
        assert!(validate_password(exact_8_codepoints, &config).is_ok());

        let short_7_codepoints = "🦀🔥✨🚀⭐💡🎉";
        assert_eq!(short_7_codepoints.chars().count(), 7);
        assert!(matches!(
            validate_password(short_7_codepoints, &config),
            Err(AppError::PasswordTooShort)
        ));

        let long_11_codepoints = "🦀🔥✨🚀⭐💡🎉🌟🌈⚡🎯";
        assert_eq!(long_11_codepoints.chars().count(), 11);
        assert!(matches!(
            validate_password(long_11_codepoints, &config),
            Err(AppError::PasswordTooLong)
        ));
    }

    #[test]
    fn login_response_debug_redacts_token() {
        let resp_with_token = LoginResponse::with_token(Uuid::nil(), "secret-bearer-token");
        let debug_str = format!("{resp_with_token:?}");
        assert!(!debug_str.contains("secret-bearer-token"));
        assert!(debug_str.contains("[redacted]"));

        let resp_no_token = LoginResponse::new(Uuid::nil());
        let debug_no_token = format!("{resp_no_token:?}");
        assert!(debug_no_token.contains("None"));
    }

    #[test]
    fn login_response_keeps_flat_wire_shapes() {
        let user_id = Uuid::nil();
        let session = serde_json::to_value(LoginResponse::with_token(user_id, "raw-token"))
            .expect("serialize");
        assert_eq!(session["user_id"], user_id.to_string());
        assert_eq!(session["token"], "raw-token");
        assert!(session.get("two_factor_required").is_none());

        let challenge = serde_json::to_value(LoginResponse::two_factor_required("challenge"))
            .expect("serialize");
        assert_eq!(challenge["two_factor_required"], true);
        assert_eq!(challenge["challenge_token"], "challenge");
        assert!(challenge.get("user_id").is_none());

        let debug_challenge = format!("{:?}", LoginResponse::two_factor_required("challenge"));
        assert!(!debug_challenge.contains("\"challenge\""));
    }

    #[test]
    fn request_debug_redacts_secrets() {
        let signup = SignupRequest {
            email: "user@example.com".to_string(),
            password: "SuperSecret123!".to_string(),
        };
        let rendered = format!("{signup:?}");
        assert!(!rendered.contains("SuperSecret123!"));
        assert!(rendered.contains("user@example.com"));

        let login = LoginRequest {
            email: "user@example.com".to_string(),
            password: "SuperSecret123!".to_string(),
        };
        assert!(!format!("{login:?}").contains("SuperSecret123!"));

        let confirm = PasswordResetConfirmRequest {
            token: "a".repeat(64),
            new_password: "SuperSecret123!".to_string(),
        };
        let rendered = format!("{confirm:?}");
        assert!(!rendered.contains("SuperSecret123!"));
        assert!(!rendered.contains(&"a".repeat(64)));

        let verify = VerifyEmailRequest {
            token: "b".repeat(64),
        };
        assert!(!format!("{verify:?}").contains(&"b".repeat(64)));
    }
}
