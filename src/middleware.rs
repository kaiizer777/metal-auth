//! HTTP middleware components.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod auth;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub mod csrf;
pub mod headers;

#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use auth::require_auth;
#[cfg(all(
    feature = "axum",
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
pub use csrf::csrf_middleware;
#[cfg(feature = "axum")]
pub use headers::security_headers_middleware;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub use auth::AuthUser;
