//! # metal-auth
//!
//! A modular authentication and identity library for Rust built on Axum and SQLx.
//!
//! ## Architectural Layers
//!
//! - **Configuration** ([`Config`], [`AppConfig`]): Infrastructure parameters (database connection pool,
//!   CORS rules, base URLs) and OWASP-compliant authentication security bounds (Argon2id cost parameters,
//!   password length constraints, token TTLs).
//! - **Security & Cryptography** ([`crypto`]): Argon2id password hashing with timing-parity verification,
//!   cryptographically secure token generation, and password blocklist validation.
//! - **State & Services** ([`AppState`], [`Auth`], [`AuthService`], [`AuthServiceImpl`]): Centralized application
//!   state and transactional authentication business logic with anti-enumeration safeguards.
//! - **Email Dispatch** ([`EmailDispatcher`], [`EmailSender`], [`NoopEmailSender`]): Configurable email hooks
//!   for verification and password reset workflows; delivery is always detached from the request path.
//! - **Persistence Models** ([`User`], [`Session`], [`VerificationToken`], [`PasswordResetToken`]): Strongly-typed
//!   PostgreSQL entities preventing credential leaks across serialization boundaries, paired with client-facing
//!   DTOs ([`UserResponse`]).
//! - **Error Handling** ([`AppError`], [`ConfigError`], [`ErrorCode`], [`ErrorResponse`]): Standardized typed
//!   error codes, field-level configuration failures, and unified JSON response envelopes.
//! - **HTTP Routing** ([`auth_routes`]): Preconfigured Axum authentication route definitions (callers must attach [`cors_layer`](handler::cors_layer) if not using [`handler::create_router`]).
//!
//! ## Extension Boundaries
//!
//! - [`session`]: Extension module reserved for future phase stateful session storage backends and lifecycle policies.
//! - [`oauth`]: Extension module reserved for future phase OAuth2 and OpenID Connect (OIDC) identity provider integrations.

pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod email;
pub mod error;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod handler;
pub mod middleware;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod oauth;
pub mod ratelimit;
pub mod session;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod state;
pub mod totp;

pub use auth::UserResponse;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use auth::{Auth, AuthService, AuthServiceImpl, AuthenticatedLogin};
pub use config::{
    AppConfig, Config, DatabaseBackend, MongoConfig, OAuthConfig, ProviderConfig, RateLimitConfig,
    SessionConfig, TotpConfig, redact_url,
};
#[cfg(feature = "mongodb")]
pub use db::MongoStore;
#[cfg(feature = "mysql")]
pub use db::MySqlStore;
#[cfg(feature = "postgres")]
pub use db::PostgresStore;
pub use db::models::{
    EmailOutbox, OAuthAccount, PasswordResetToken, Session, User, VerificationToken,
};
pub use db::store::{
    DatabaseStore, OAuthStore, OutboxStore, SessionStore, StoreTx, TokenStore, TotpStore, UserStore,
};
pub use email::{
    DynError, EmailDispatcher, EmailSender, NoopEmailSender, OutboxWorkerConfig,
    PasswordResetEmailPayload, SharedEmailSender, VerificationEmailPayload,
};
pub use error::{AppError, AppResult, ConfigError, DbError, ErrorCode, ErrorResponse};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use handler::{auth_routes, oauth_routes, session_routes, totp_routes};
pub use middleware::security_headers_middleware;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use middleware::{AuthUser, csrf_middleware, require_auth};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use oauth::{
    AppleProvider, DiscordProvider, FacebookProvider, GitHubProvider, GoogleProvider,
    MicrosoftProvider, OAUTH_BODY_LIMIT, OAuthCallbackOutcome, OAuthCallbackResult, OAuthProvider,
    OAuthService, OAuthStateManager, OAuthStatePayload, OAuthTokenResponse, OAuthUserInfo,
    PKCEChallenge, SUPPORTED_PROVIDERS, TokenResponse, UserInfo, XProvider,
    build_clear_state_cookie, build_clear_state_cookie_for_provider,
    build_clear_state_cookie_header, build_clear_state_cookie_header_for_provider,
    build_oauth_http_client, build_state_cookie, build_state_cookie_for_provider,
    build_state_cookie_header, build_state_cookie_header_for_provider, compute_challenge,
    create_state_cookie_value, extract_state_cookie, generate_pkce, generate_state_token,
    validate_state, verify_pkce,
};
pub use ratelimit::{RateLimiter, rate_limit_key};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use session::SessionService;
pub use session::{
    SessionCookieSource, clear_session_cookie, has_bearer_token, read_bearer_token,
    read_session_cookie, set_csrf_cookie, set_session_cookie,
};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use state::AppState;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use totp::service::{EnrollTotpResponse, FreshAuthProof, TotpService};

#[cfg(any(test, feature = "test-utils"))]
pub use email::test_utils;
