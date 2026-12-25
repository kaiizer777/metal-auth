use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::request::Parts,
};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use axum::Router;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use tower_http::trace::TraceLayer;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::adapter::axum::middleware::security_headers_middleware;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::error::AppError;
use crate::{config::Config, error::ConfigError, handler::cors::CorsPolicy};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::{
    handler::{auth, oauth, require_totp_key, session, totp},
    state::AppState,
};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
async fn fallback_not_found() -> AppError {
    AppError::NotFound
}

/// Socket peer address of the current request, if the server provides connect info.
///
/// Populated by `into_make_service_with_connect_info::<SocketAddr>()`. Never rejects:
/// a router mounted without connect info yields `None`, so the caller falls back
/// instead of failing the request.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for PeerAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}

/// If `cfg.allowed_origins` is empty, cross-origin requests are denied by default
/// using `AllowOrigin::list([])`. Credentials (`allow_credentials(true)`) are enabled
/// for cookie session support.
///
/// Returns an error if any origin, method, or header in `cfg` cannot be parsed.
pub fn cors_layer(cfg: &Config) -> Result<CorsLayer, ConfigError> {
    let policy = CorsPolicy::from_config(cfg)?;
    let allow_origin = if policy.allowed_origins.is_empty() {
        AllowOrigin::list([])
    } else {
        AllowOrigin::list(policy.allowed_origins)
    };

    Ok(CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(AllowMethods::list(policy.allowed_methods))
        .allow_headers(AllowHeaders::list(policy.allowed_headers))
        .allow_credentials(policy.allow_credentials))
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub fn create_router(state: AppState) -> Result<Router, AppError> {
    // `AppState` fields are public, so validate here too: no router is served from a
    // config that failed validation.
    state.config.validate().map_err(AppError::Config)?;
    require_totp_key(Some(&state.config))?;
    let cors = cors_layer(&state.config)?;

    let oauth_router = oauth::routes(state.clone());
    let auth_router = auth::routes_with_app_state_with_totp_routes(state.clone(), true)?
        .merge(session::routes(state.clone()))
        .merge(totp::routes(state.clone())?)
        .merge(oauth_router.clone());

    Ok(Router::new()
        .nest("/auth", auth_router)
        .nest("/api/auth", oauth_router)
        .fallback(fallback_not_found)
        .layer(cors)
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    uri = %request.uri().path(),
                    version = ?request.version(),
                )
            },
        )))
}
