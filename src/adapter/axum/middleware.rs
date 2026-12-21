use axum::{
    body::Body,
    http::{Request, Response},
    middleware::Next,
};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use axum::{
    extract::{FromRequestParts, State},
    http::request::Parts,
};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use crate::{
    db::models::Session,
    error::{AppError, ErrorCode},
    middleware::{
        auth::{AuthUser, resolve_auth_session},
        csrf::evaluate_csrf,
    },
    state::AppState,
};

/// Middleware injecting OWASP ASVS Level 1 security headers and auth route cache controls.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let mut res = next.run(req).await;
    crate::middleware::headers::apply_security_headers(&method, &path, res.headers_mut());
    res
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| AppError::from_code(ErrorCode::SessionNotFound))
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
impl<S> FromRequestParts<S> for Session
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| AppError::from_code(ErrorCode::SessionNotFound))
    }
}

/// Axum middleware enforcing session authentication via cookie or bearer token.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response<Body>, AppError> {
    let (auth_user, session) = resolve_auth_session(&state, req.headers()).await?;

    // Share the validated row with handlers (e.g. GET /auth/session) so they
    // don't re-SELECT the same session `require_auth` just checked and touched.
    req.extensions_mut().insert(auth_user);
    req.extensions_mut().insert(session);
    Ok(next.run(req).await)
}

/// CSRF middleware using the Double Submit Cookie pattern bound to the active session.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn csrf_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response<Body>, AppError> {
    let extension_session = req.extensions().get::<Session>().cloned();
    let outcome = evaluate_csrf(
        &state,
        req.method(),
        req.uri().path(),
        req.headers(),
        extension_session,
    )
    .await?;

    if let Some(bound_session) = outcome.bound_session {
        req.extensions_mut().insert(bound_session);
    }

    let mut response = next.run(req).await;

    if let Some(cookie_hv) = outcome.repair_cookie {
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, cookie_hv);
    }

    Ok(response)
}

/// Attach the session-bound CSRF cookie on safe methods when the
/// presented cookie differs from the session's stored token.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub async fn maybe_attach_csrf_cookie(
    req: Request<Body>,
    next: Next,
    state: &AppState,
) -> Result<Response<Body>, AppError> {
    let extension_session = req.extensions().get::<Session>().cloned();
    let repair_cookie = crate::middleware::csrf::compute_csrf_cookie_repair(
        req.headers(),
        extension_session,
        state,
    )
    .await?;
    let mut response = next.run(req).await;

    if let Some(cookie_hv) = repair_cookie {
        response.headers_mut().append("set-cookie", cookie_hv);
    }

    Ok(response)
}
