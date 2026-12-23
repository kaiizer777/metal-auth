//! # metal-auth
//!
//! A modular, framework-neutral authentication and identity library for Rust with an
//! optional Axum adapter (`default = ["postgres", "axum"]`), backed by PostgreSQL,
//! MySQL, or MongoDB behind one store trait.
//!
//! ## Architectural Layers
//!
//! - **Configuration** ([`Config`], [`AppConfig`]): the single source of runtime settings. Infrastructure
//!   parameters (database connection pool, CORS rules, base URLs), authentication security bounds, and
//!   proxy trust live in one [`Config`]; nothing else is read at runtime.
//! - **Security & Cryptography** ([`crypto`]): Argon2id password hashing with timing-parity verification,
//!   cryptographically secure token generation, and password blocklist validation.
//! - **State & Services** ([`AppState`], [`Auth`], [`AuthCore`], [`AuthService`], [`AuthServiceImpl`]): Centralized
//!   application state and transactional authentication business logic with anti-enumeration safeguards.
//! - **Email Dispatch** ([`EmailDispatcher`], [`EmailSender`], [`NoopEmailSender`]): Configurable email hooks
//!   for verification and password reset workflows; delivery is always detached from the request path.
//! - **Persistence Models** ([`User`], [`Session`], [`VerificationToken`], [`PasswordResetToken`]): Strongly-typed
//!   backend-agnostic entities preventing credential leaks across serialization boundaries, paired with client-facing
//!   DTOs ([`UserResponse`]).
//! - **Error Handling** ([`AppError`], [`ConfigError`], [`ErrorCode`], [`ErrorResponse`]): Standardized typed
//!   error codes, field-level configuration failures, and unified JSON response envelopes.
//! - **HTTP Routing** (`axum` feature): Preconfigured Axum authentication route definitions
//!   (`auth_routes`, `oauth_routes`, `session_routes`, `totp_routes`, `handler::create_router`,
//!   `handler::cors_layer`). With any database backend feature, [`AuthCore`] is the framework-neutral
//!   facade holding the validated state, and the framework-neutral operations
//!   `handler::{auth,oauth,session,totp}::*_op` also compile without `axum`, using
//!   [`handler::RequestContext`], [`handler::HttpReply`], [`handler::OpError`],
//!   [`handler::parse_json_body`], [`handler::client_ip`], [`handler::resolve_client_ip`], and
//!   [`handler::require_totp_key`].
//!
//! ## Configuration Source
//!
//! [`Config`] is the only runtime settings structure. Build it in memory ([`Config::default`], field
//! assignment, [`Config::from_lookup`]) or read the process environment with [`Config::from_env`] — the
//! only function that reads the environment. No library call loads a `.env` file or mutates
//! process-global state.
//!
//! [`Auth::new`] uses exactly the [`Config`] it is handed. [`Auth::from_env`] is the single explicit
//! convenience for deployments configured entirely from the environment.
//!
//! `Config::auth.require_email_verification = false` is a named weakening mode: it lets unverified
//! accounts log in and must be selected on purpose. The default is the secure value.
//!
//! ## Serving
//!
//! With the default `axum` feature enabled, client addresses for rate limits and audit records come
//! from the socket peer. Serve the router with connect info so the peer is present:
//!
//! ```text
//! axum::serve(
//!     listener,
//!     auth.into_router()
//!         .into_make_service_with_connect_info::<std::net::SocketAddr>(),
//! )
//! ```
//!
//! `X-Forwarded-For` is ignored unless `Config::trust_proxy_hops` is greater than zero, in which case
//! its Nth-from-right entry (N = hops) is the client. Without connect info and without trusted hops,
//! every request shares one collapsed `127.0.0.1` rate-limit bucket.
//!
//! ## JWT crypto provider
//!
//! This crate installs `aws_lc_rs` as the sole `jsonwebtoken` crypto
//! provider. Do not enable a second provider (e.g. `rust_crypto`)
//! downstream: with both features, `jsonwebtoken` falls back to a
//! panic-only provider on first use. On Windows x86_64, building
//! `aws-lc-sys` needs NASM installed or `AWS_LC_SYS_PREBUILT_NASM=1`.
//!
//! ## Extension Boundaries
//!
//! - [`session`]: Extension module reserved for future phase stateful session storage backends and lifecycle policies.
//! - [`oauth`]: Extension module reserved for future phase OAuth2 and OpenID Connect (OIDC) identity provider integrations.

pub mod adapter;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod email;
pub mod error;
pub mod handler;
pub mod middleware;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod oauth;
pub mod ratelimit;
pub mod session;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod state;
pub mod totp;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use auth::Auth;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use auth::AuthCore;
pub use auth::UserResponse;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use auth::{AuthService, AuthServiceImpl, AuthenticatedLogin};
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
    DatabaseStore, DualRateHitOutcome, OAuthStore, OutboxStore, RateHitOutcome, RateHitRejection,
    RateHitSpec, SessionStore, SharedStateStore, StoreTx, TokenStore, TotpStore, UserStore,
};
pub use email::{
    DynError, EmailDispatcher, EmailSender, NoopEmailSender, OutboxWorkerConfig,
    PasswordResetEmailPayload, SharedEmailSender, VerificationEmailPayload,
};
pub use error::{AppError, AppResult, ConfigError, DbError, ErrorCode, ErrorResponse};
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use handler::{auth_routes, oauth_routes, session_routes, totp_routes};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use middleware::AuthUser;
#[cfg(feature = "axum")]
pub use middleware::security_headers_middleware;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use middleware::{csrf_middleware, require_auth};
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
    CookieResolution, SessionCookieSource, clear_session_cookie, has_bearer_token,
    read_bearer_token, read_session_cookie, resolve_cookie, set_csrf_cookie, set_session_cookie,
};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use state::AppState;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use totp::service::{EnrollTotpResponse, FreshAuthProof, TotpService};

#[cfg(any(test, feature = "test-utils"))]
pub use email::test_utils;
