//! OAuth2 and OpenID Connect (OIDC) integration flows and provider interfaces.
//!
//! # Architectural Boundary
//!
//! This module provides OAuth2 and OIDC identity delegation with PKCE (RFC 7636) and
//! CSRF state validation (RFC 6749) across Google, GitHub, Apple, Microsoft, Discord,
//! Facebook, and X identity providers.
//!
pub mod apple;
pub mod discord;
pub mod facebook;
pub mod github;
pub mod google;
pub mod microsoft;
pub mod pkce;
pub mod provider;
pub mod service;
pub mod state;
pub mod x;

pub use apple::AppleProvider;
pub use discord::DiscordProvider;
pub use facebook::FacebookProvider;
pub use github::GitHubProvider;
pub use google::GoogleProvider;
pub use microsoft::MicrosoftProvider;
pub use pkce::{PKCEChallenge, compute_challenge, generate_pkce, verify_pkce};
pub use provider::{
    OAUTH_BODY_LIMIT, OAuthProvider, OAuthTokenResponse, OAuthUserInfo, SUPPORTED_PROVIDERS,
    TokenResponse, UserInfo, build_oauth_http_client,
};
pub use service::{OAuthCallbackOutcome, OAuthCallbackResult, OAuthService};
pub use state::{
    OAuthStateManager, OAuthStatePayload, build_clear_state_cookie,
    build_clear_state_cookie_for_provider, build_clear_state_cookie_header,
    build_clear_state_cookie_header_for_provider, build_state_cookie,
    build_state_cookie_for_provider, build_state_cookie_header,
    build_state_cookie_header_for_provider, create_state_cookie_value, extract_state_cookie,
    generate_state_token, validate_state,
};
pub use x::XProvider;
