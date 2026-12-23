//! CSRF protection via Double Submit Cookie pattern bound to the
//! authenticated session's stored token.

#[cfg(all(test, feature = "axum", feature = "postgres"))]
use http::Method;
use subtle::ConstantTimeEq;

use crate::{
    db::models::Session,
    error::{AppError, ErrorCode},
    session::{
        bearer::has_bearer_token,
        cookie::{
            CSRF_COOKIE_NAME, CookieResolution, read_session_cookie, resolve_cookie,
            set_csrf_cookie,
        },
    },
    state::AppState,
};

#[cfg(feature = "axum")]
pub use crate::adapter::axum::middleware::{csrf_middleware, maybe_attach_csrf_cookie};

/// Outcome of framework-neutral CSRF evaluation.
pub struct CsrfOutcome {
    /// Bound session verified on mutating requests, to be attached as a request extension.
    pub bound_session: Option<Session>,
    /// Set-Cookie header value to repair a missing/stale CSRF cookie on safe methods.
    pub repair_cookie: Option<http::HeaderValue>,
}

/// Framework-neutral session-bound Double Submit Cookie CSRF evaluation and
/// safe-method cookie repair.
///
/// A mutating request passes only when the `csrf_token` cookie and the
/// `X-CSRF-Token` header both equal the authenticated session's stored
/// CSRF token. The bound token comes from the `Session` request
/// extension inserted by `require_auth`, or — on routes without it —
/// from a lookup by the raw session cookie. Safe-method evaluation
/// fills [`CsrfOutcome::repair_cookie`] to overwrite a missing or wrong CSRF
/// cookie with the bound token; with no resolvable session it leaves it unset.
///
/// # Split-Host Architecture & Subdomain Scope
/// By default, cookies are host-only. In split-host or multi-subdomain architectures (e.g.
/// frontend SPA hosted on `app.example.com` making requests to an API at `api.example.com`),
/// host-only cookies cannot be read across origins by client JavaScript. Operators must
/// configure `SESSION_COOKIE_DOMAIN` (e.g. `.example.com`) in [`crate::config::SessionConfig`]
/// so that frontend JavaScript can read the `csrf_token` cookie and submit it in the `X-CSRF-Token` header.
/// Additionally, `SESSION_COOKIE_PATH` must encompass both the frontend document application and the auth
/// API routes (typically `/`) so browsers expose the cookie to frontend JavaScript.
///
/// # Invariant: CSRF Cookie Removal on Invalidation
/// CSRF token cookie expiration (`Set-Cookie: csrf_token=; Max-Age=0`) must strictly be associated
/// with valid authenticated session invalidation (e.g., successful logout where the session was
/// authenticated). Unauthenticated requests must never clear cookies, preventing cross-site state destruction.
///
/// # Scope Exemption: Apple OAuth `form_post` Callback
/// Cross-site POSTs to `/oauth/apple/callback`, `/auth/oauth/apple/callback`, and
/// `/api/auth/oauth/apple/callback` bypass CSRF header checks because Apple Sign In delivers
/// `form_post` callbacks cross-origin and authenticates them via signed OAuth state. All other
/// OAuth callbacks and link/unlink routes remain subject to CSRF verification when cookies are present.
pub async fn evaluate_csrf(
    state: &AppState,
    method: &http::Method,
    path: &str,
    headers: &http::HeaderMap,
    extension_session: Option<Session>,
) -> Result<CsrfOutcome, AppError> {
    let session_cookie = resolve_cookie(headers, &state.config.session.cookie_name);
    let has_csrf_cookie = read_session_cookie(headers, CSRF_COOKIE_NAME).is_some();
    let has_csrf_header = headers.contains_key("x-csrf-token");

    // Bearer requests carry no CSRF pair, so they are exempt only when no
    // session cookie is presented at all. An ambiguous cookie is not absent:
    // exempting it would let a bearer header skip the double-submit check on
    // a browser whose session cannot be identified.
    if has_bearer_token(headers) && matches!(session_cookie, CookieResolution::Absent) {
        return Ok(CsrfOutcome {
            bound_session: None,
            repair_cookie: None,
        });
    }

    if matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::TRACE
    ) {
        let repair_cookie = compute_csrf_cookie_repair(headers, extension_session, state).await?;
        return Ok(CsrfOutcome {
            bound_session: None,
            repair_cookie,
        });
    }

    if is_apple_oauth_callback_path(path) {
        return Ok(CsrfOutcome {
            bound_session: None,
            repair_cookie: None,
        });
    }

    // A conflicting session cookie is not "no session": with no already-bound
    // session to fall back on, the CSRF pair cannot be verified, so reject
    // instead of passing the request as anonymous.
    if matches!(session_cookie, CookieResolution::Ambiguous) && extension_session.is_none() {
        tracing::warn!(event = "csrf_session_cookie_ambiguous");
        return Err(AppError::from_code(ErrorCode::CsrfTokenInvalid));
    }

    // Ambiguity is not absence: keep the request on the bound-pair path.
    let session_presented = !matches!(session_cookie, CookieResolution::Absent);
    if !session_presented && !has_csrf_cookie && !has_csrf_header {
        return Ok(CsrfOutcome {
            bound_session: None,
            repair_cookie: None,
        });
    }

    let raw_session_id = match session_cookie {
        CookieResolution::Unique(raw) => Some(raw),
        CookieResolution::Absent | CookieResolution::Ambiguous => None,
    };
    let bound_session =
        match resolve_bound_csrf_token(extension_session, raw_session_id, state).await {
            BoundCsrfToken::NoAuthority => {
                return Ok(CsrfOutcome {
                    bound_session: None,
                    repair_cookie: None,
                });
            }
            BoundCsrfToken::Unavailable(error) => {
                drop(error);
                tracing::error!(event = "csrf_session_lookup_failed");
                return Err(AppError::Internal);
            }
            BoundCsrfToken::Bound(session) => session,
        };

    let csrf_cookie_val = read_session_cookie(headers, CSRF_COOKIE_NAME);
    let csrf_header_val = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());

    let (Some(cookie_val), Some(header_val)) = (csrf_cookie_val, csrf_header_val) else {
        return Err(AppError::from_code(ErrorCode::CsrfTokenMissing));
    };
    let cookie_trim = cookie_val.trim();
    let header_trim = header_val.trim();

    if cookie_trim.is_empty() || header_trim.is_empty() {
        return Err(AppError::from_code(ErrorCode::CsrfTokenMissing));
    }

    let Some(bound_token) = bound_session.csrf_token.as_ref() else {
        tracing::warn!(event = "csrf_mismatch", reason = "unbound_token");
        return Err(AppError::from_code(ErrorCode::CsrfTokenInvalid));
    };
    let bound_trim = bound_token.trim();

    if cookie_trim.len() != bound_trim.len() || header_trim.len() != bound_trim.len() {
        tracing::warn!(
            event = "csrf_mismatch",
            reason = "invalid_or_mismatched_token_length"
        );
        return Err(AppError::from_code(ErrorCode::CsrfTokenInvalid));
    }

    let cookie_bytes = cookie_trim.as_bytes();
    let header_bytes = header_trim.as_bytes();
    let bound_bytes = bound_trim.as_bytes();

    let ct_eq: bool = (cookie_bytes.ct_eq(header_bytes)
        & cookie_bytes.ct_eq(bound_bytes)
        & header_bytes.ct_eq(bound_bytes))
    .into();

    if !ct_eq {
        tracing::warn!(event = "csrf_mismatch");
        return Err(AppError::from_code(ErrorCode::CsrfTokenInvalid));
    }

    Ok(CsrfOutcome {
        bound_session: Some(bound_session),
        repair_cookie: None,
    })
}

/// Classification of the session authority behind a request's CSRF token.
enum BoundCsrfToken {
    /// A live session resolved; the full row binds the pair and, on the
    /// mutating path only, propagates to the handler as an extension.
    Bound(Session),
    /// No live session: no extension and no cookie, or the lookup reported
    /// the session missing or expired. The request carries no authority.
    NoAuthority,
    /// The lookup failed for any other reason; callers must fail closed.
    Unavailable(AppError),
}

/// Classify a session lookup for CSRF binding, mirroring
/// `classify_presented_session` in the OAuth callback guard: only an
/// explicit not-found or expired result means "no authority".
fn classify_bound_token(lookup: Result<Session, AppError>) -> BoundCsrfToken {
    match lookup {
        Ok(session) => BoundCsrfToken::Bound(session),
        Err(AppError::SessionNotFound | AppError::SessionExpired) => BoundCsrfToken::NoAuthority,
        Err(error) => BoundCsrfToken::Unavailable(error),
    }
}

/// Resolve the live session binding a request's CSRF pair.
///
/// Extension first: `require_auth` already validated the session and
/// inserted its row, so never re-query. Fallback: resolve by the raw
/// session cookie through the existing service lookup (CSRF-only routes
/// such as logout have no `require_auth` ahead of this middleware).
/// At most one store lookup, and none without an extension or cookie.
async fn resolve_bound_csrf_token(
    extension_session: Option<Session>,
    raw_session_id: Option<String>,
    state: &AppState,
) -> BoundCsrfToken {
    if let Some(session) = extension_session {
        return BoundCsrfToken::Bound(session);
    }

    let Some(raw_id) = raw_session_id else {
        return BoundCsrfToken::NoAuthority;
    };
    classify_bound_token(state.session_service.get_session(&raw_id).await)
}

fn is_apple_oauth_callback_path(path: &str) -> bool {
    matches!(
        path,
        "/oauth/apple/callback" | "/auth/oauth/apple/callback" | "/api/auth/oauth/apple/callback"
    )
}

/// Compute the `Set-Cookie` header value to repair a missing/stale CSRF cookie on safe methods.
pub async fn compute_csrf_cookie_repair(
    headers: &http::HeaderMap,
    extension_session: Option<Session>,
    state: &AppState,
) -> Result<Option<http::HeaderValue>, AppError> {
    let raw_session_id = read_session_cookie(headers, &state.config.session.cookie_name);
    let bound_token = match resolve_bound_csrf_token(extension_session, raw_session_id, state).await
    {
        BoundCsrfToken::Bound(session) => session.csrf_token,
        BoundCsrfToken::NoAuthority => None,
        BoundCsrfToken::Unavailable(error) => {
            drop(error);
            tracing::error!(event = "csrf_session_lookup_failed");
            return Err(AppError::Internal);
        }
    };

    let Some(bound_token) = bound_token else {
        return Ok(None);
    };

    let presented = read_session_cookie(headers, CSRF_COOKIE_NAME);
    let bound_trim = bound_token.trim();
    let matches_bound = presented.as_deref().is_some_and(|value| {
        let value_trim = value.trim();
        value_trim.len() == bound_trim.len()
            && bool::from(value_trim.as_bytes().ct_eq(bound_trim.as_bytes()))
    });

    if matches_bound {
        return Ok(None);
    }

    match set_csrf_cookie(&state.config, bound_trim) {
        Ok(cookie_hv) => Ok(Some(cookie_hv)),
        Err(e) => {
            tracing::error!(event = "csrf_cookie_build_failed", error = %e);
            Ok(None)
        }
    }
}

#[cfg(all(test, feature = "axum", feature = "postgres"))]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::to_bytes,
        middleware::from_fn_with_state,
        routing::{get, post},
    };
    use axum::{
        body::Body,
        http::{Request, Response},
    };
    #[cfg(feature = "postgres")]
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use crate::{config::Config, error::ErrorResponse};

    #[cfg(feature = "postgres")]
    fn test_app_state() -> AppState {
        let cfg = Config {
            database_url: "postgres://postgres:postgres@127.0.0.1:1/postgres".to_string(),
            auth: crate::config::AppConfig {
                // No sender in this fixture.
                require_email_verification: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let pool = PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy(&cfg.database_url)
            .expect("lazy pool");
        AppState::new(pool, cfg).expect("AppState::new")
    }

    #[cfg(feature = "postgres")]
    fn test_router(state: AppState) -> Router {
        Router::new()
            .route("/test", get(|| async { "get_ok" }))
            .route("/test", post(|| async { "post_ok" }))
            .layer(from_fn_with_state(state.clone(), csrf_middleware))
            .with_state(state)
    }

    const BOUND_CSRF_TOKEN: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PLANTED_CSRF_TOKEN: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const ROTATED_CSRF_TOKEN: &str =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn bound_session(csrf_token: Option<&str>) -> Session {
        let now = chrono::Utc::now();
        Session {
            id: uuid::Uuid::new_v4(),
            user_id: uuid::Uuid::new_v4(),
            token_hash: "d".repeat(64),
            created_at: now,
            last_active_at: now,
            absolute_expires_at: now,
            session_type: "cookie".to_string(),
            csrf_token: csrf_token.map(str::to_string),
        }
    }

    /// Router with a `Session` extension inserted ahead of CSRF,
    /// mirroring `require_auth` ordering (insert layer stays outermost).
    fn bound_test_router(state: AppState, session: Session) -> Router {
        use axum::{extract::State, middleware::Next};

        Router::new()
            .route("/test", get(|| async { "get_ok" }))
            .route("/test", post(|| async { "post_ok" }))
            .layer(from_fn_with_state(state.clone(), csrf_middleware))
            .layer(from_fn_with_state(
                session,
                |State(session): State<Session>, mut req: Request<Body>, next: Next| async move {
                    req.extensions_mut().insert(session);
                    next.run(req).await
                },
            ))
            .with_state(state)
    }

    async fn assert_csrf_rejected(resp: Response<Body>, code: ErrorCode) {
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, code);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn safe_method_get_issues_bound_csrf_cookie() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header("cookie", format!("{cookie_name}=session_value"))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains(&format!("csrf_token={BOUND_CSRF_TOKEN}")));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(!set_cookie.contains("HttpOnly"));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn safe_method_get_with_wrong_csrf_cookie_overwrites_with_bound() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={PLANTED_CSRF_TOKEN}"),
            )
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains(&format!("csrf_token={BOUND_CSRF_TOKEN}")));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn safe_method_get_with_bound_csrf_cookie_does_not_reissue() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_none());
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn safe_method_get_without_session_issues_nothing() {
        let state = test_app_state();
        let app = test_router(state);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header("cookie", format!("csrf_token={PLANTED_CSRF_TOKEN}"))
            .body(Body::empty())
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_none());

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_none());
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bearer_token_bypasses_csrf_on_post() {
        let state = test_app_state();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        // Self-consistent pair that is not the bound token: the request
        // reaches the handler only because the bearer bypass skips the
        // bound-token comparison.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("authorization", "Bearer some_jwt_or_token")
            .header("cookie", format!("csrf_token={PLANTED_CSRF_TOKEN}"))
            .header("x-csrf-token", PLANTED_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"post_ok");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bearer_with_session_cookie_does_not_bypass_csrf() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("authorization", "Bearer some_dummy_token")
            .header("cookie", format!("{cookie_name}=session_value_123"))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InternalError);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn matching_cookie_and_header_passes_on_post() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn missing_header_returns_403_csrf_token_missing() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token=abc"),
            )
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenMissing);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn missing_cookie_returns_403_csrf_token_missing() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", format!("{cookie_name}=session_value"))
            .header("x-csrf-token", "abc")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenMissing);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn token_mismatch_returns_403_csrf_token_invalid() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!(
                    "{cookie_name}=session_value; \
                     csrf_token=0123456789abcdef0123456789abcdef"
                ),
            )
            .header("x-csrf-token", "fedcba9876543210fedcba9876543210")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenInvalid);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn different_length_tokens_return_403_without_panic() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token=short"),
            )
            .header("x-csrf-token", "very_long_token_string")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenInvalid);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn empty_tokens_in_cookie_and_header_rejected_as_missing() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token="),
            )
            .header("x-csrf-token", "")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenMissing);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn whitespace_tokens_rejected_as_missing() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token=   "),
            )
            .header("x-csrf-token", "   ")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::CsrfTokenMissing);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn sixty_four_char_matching_tokens_pass() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn oauth_callback_post_routes_bypass_csrf_even_with_session_cookie() {
        let state = test_app_state();
        let app = Router::new()
            .route("/oauth/apple/callback", post(|| async { "ok" }))
            .route("/auth/oauth/apple/callback", post(|| async { "ok" }))
            .route("/api/auth/oauth/apple/callback", post(|| async { "ok" }))
            .layer(from_fn_with_state(state.clone(), csrf_middleware))
            .with_state(state);

        for uri in [
            "/oauth/apple/callback",
            "/auth/oauth/apple/callback?foo=bar",
            "/api/auth/oauth/apple/callback",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("cookie", "sid=session123; csrf_token=existing")
                .body(Body::empty())
                .unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK, "uri={uri}");
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn oauth_link_unlink_and_non_exact_callback_paths_enforce_csrf() {
        use axum::{extract::State, middleware::Next};

        let state = test_app_state();
        let app = Router::new()
            .fallback(post(|| async { "ok" }))
            .layer(from_fn_with_state(state.clone(), csrf_middleware))
            .layer(from_fn_with_state(
                bound_session(Some(BOUND_CSRF_TOKEN)),
                |State(session): State<Session>, mut req: Request<Body>, next: Next| async move {
                    req.extensions_mut().insert(session);
                    next.run(req).await
                },
            ))
            .with_state(state);

        for uri in [
            "/auth/oauth/google/link",
            "/auth/oauth/google/unlink",
            "/auth/oauth/google/callback",
            "/api/auth/oauth/google/link",
            "/auth/oauth/apple/callback/",
            "/auth/oauth//callback",
            "/auth/oauth/../callback",
            "/auth/oauth/apple/extra/callback",
            "/auth/callback",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("cookie", "sid=session123")
                .body(Body::empty())
                .unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::FORBIDDEN,
                "uri={uri}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, ErrorCode::CsrfTokenMissing, "uri={uri}");
        }
    }

    #[tokio::test]
    async fn tossed_cookie_matching_header_rejected() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={PLANTED_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", PLANTED_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn bound_header_with_wrong_cookie_rejected() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={PLANTED_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn bound_cookie_with_wrong_header_rejected() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", PLANTED_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn bound_session_missing_pair_returns_csrf_token_missing() {
        for (csrf_cookie, header) in [
            (Some(BOUND_CSRF_TOKEN), None),
            (None, Some(BOUND_CSRF_TOKEN)),
            (Some(""), Some("")),
            (Some("   "), Some("   ")),
        ] {
            let state = test_app_state();
            let cookie_name = state.config.session.cookie_name.clone();
            let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

            let mut cookie = format!("{cookie_name}=session_value");
            if let Some(value) = csrf_cookie {
                cookie.push_str(&format!("; csrf_token={value}"));
            }
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri("/test")
                .header("cookie", cookie);
            if let Some(value) = header {
                builder = builder.header("x-csrf-token", value);
            }
            let req = builder.body(Body::empty()).unwrap();

            let resp = app.oneshot(req).await.unwrap();
            assert_csrf_rejected(resp, ErrorCode::CsrfTokenMissing).await;
        }
    }

    // A lone CSRF cookie/header carries no session authority, so the
    // request proceeds as anonymous exactly like a cookie-less one.
    #[tokio::test]
    async fn matching_pair_without_session_proceeds_as_anonymous() {
        let state = test_app_state();
        let app = test_router(state);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", format!("csrf_token={PLANTED_CSRF_TOKEN}"))
            .header("x-csrf-token", PLANTED_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"post_ok");
    }

    #[tokio::test]
    async fn rotated_session_rejects_previous_token() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(ROTATED_CSRF_TOKEN)));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn bound_token_none_rejects_matching_pair() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(None));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=session_value; csrf_token={PLANTED_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", PLANTED_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn bound_token_none_without_pair_returns_csrf_token_missing() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(None));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", format!("{cookie_name}=session_value"))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenMissing).await;
    }

    #[test]
    fn bound_token_classification_maps_lookup_outcomes() {
        assert!(matches!(
            classify_bound_token(Ok(bound_session(Some(BOUND_CSRF_TOKEN)))),
            BoundCsrfToken::Bound(ref session)
                if session.csrf_token.as_deref() == Some(BOUND_CSRF_TOKEN)
        ));
        assert!(matches!(
            classify_bound_token(Ok(bound_session(None))),
            BoundCsrfToken::Bound(ref session) if session.csrf_token.is_none()
        ));
        assert!(matches!(
            classify_bound_token(Err(AppError::SessionNotFound)),
            BoundCsrfToken::NoAuthority
        ));
        assert!(matches!(
            classify_bound_token(Err(AppError::SessionExpired)),
            BoundCsrfToken::NoAuthority
        ));
        assert!(matches!(
            classify_bound_token(Err(AppError::Internal)),
            BoundCsrfToken::Unavailable(AppError::Internal)
        ));
    }

    #[tokio::test]
    async fn unreachable_session_store_fails_closed_on_post_and_get() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);

        for method in [Method::POST, Method::GET] {
            let mut builder = Request::builder()
                .method(method.clone())
                .uri("/test")
                .header(
                    "cookie",
                    format!("{cookie_name}=raw_session; csrf_token={BOUND_CSRF_TOKEN}"),
                );
            if method == Method::POST {
                builder = builder.header("x-csrf-token", BOUND_CSRF_TOKEN);
            }
            let req = builder.body(Body::empty()).unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "method={method}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, ErrorCode::InternalError, "method={method}");
        }
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_is_rejected_on_post_and_allowed_on_get() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);
        let ambiguous = format!("{cookie_name}=first; {cookie_name}=second");

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", &ambiguous)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;

        // Safe methods stay exempt.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header("cookie", &ambiguous)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_rejects_even_with_a_matching_csrf_pair() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!(
                    "{cookie_name}=first; {cookie_name}=second; \
                     csrf_token={BOUND_CSRF_TOKEN}"
                ),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "a rejected request must not clear or repair cookies"
        );
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_rejects_bearer_requests_without_an_extension() {
        // Fail-closed trade-off: a bearer client whose browser also carries
        // conflicting session cookies is rejected on CSRF-mounted routes
        // (bearer sessions have no CSRF token) until the conflicting cookie
        // is removed. This mirrors a unique stale cookie, which already
        // forced the pair path.
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}=first; {cookie_name}=second"),
            )
            .header("authorization", "Bearer opaque-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "a rejected request must not clear or repair cookies"
        );
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenInvalid).await;
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_on_the_apple_callback_stays_exempt() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = Router::new()
            .route("/oauth/apple/callback", post(|| async { "apple_ok" }))
            .layer(from_fn_with_state(state.clone(), csrf_middleware))
            .with_state(state);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/apple/callback")
            .header(
                "cookie",
                format!("{cookie_name}=first; {cookie_name}=second"),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_with_bound_extension_still_verifies_the_pair() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));
        let ambiguous = format!("{cookie_name}=first; {cookie_name}=second");

        // No pair: the bound session demands one; never silently anonymous.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", &ambiguous)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenMissing).await;

        // Matching pair: the extension binds it despite the ambiguous raw cookie.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{ambiguous}; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn ambiguous_session_cookie_with_bearer_and_bound_extension_still_verifies_the_pair() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = bound_test_router(state, bound_session(Some(BOUND_CSRF_TOKEN)));
        let ambiguous = format!("{cookie_name}=first; {cookie_name}=second");

        // No pair: the bound session demands one; the bearer header cannot
        // exempt the request from the pair path.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header("cookie", &ambiguous)
            .header("authorization", "Bearer opaque-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_csrf_rejected(resp, ErrorCode::CsrfTokenMissing).await;

        // Matching pair: the extension binds it despite the ambiguous raw cookie.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/test")
            .header(
                "cookie",
                format!("{ambiguous}; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .header("authorization", "Bearer opaque-token")
            .header("x-csrf-token", BOUND_CSRF_TOKEN)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn identical_duplicate_session_cookie_is_not_ambiguous() {
        let state = test_app_state();
        let cookie_name = state.config.session.cookie_name.clone();
        let app = test_router(state);

        for cookie in [
            format!("{cookie_name}=same"),
            format!("{cookie_name}=same; {cookie_name}=same"),
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/test")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap();
            // Not the ambiguity rejection: it reaches the (unreachable) store
            // lookup exactly like a single session cookie does.
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, ErrorCode::InternalError);
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn expired_session_cookie_proceeds_as_anonymous_without_cookie_changes() {
        use std::sync::Arc;

        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        dotenvy::dotenv().ok();
        let Ok(url) = std::env::var("DATABASE_URL") else {
            assert!(
                std::env::var_os("CI").is_none(),
                "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
            );
            eprintln!("SKIP: DB-backed csrf tests need DATABASE_URL");
            return;
        };

        let pool = crate::db::init_pool_with_options(
            &url,
            crate::db::DbPoolOptions {
                max_connections: 5,
                min_connections: 1,
                ..Default::default()
            },
        )
        .await
        .expect("DATABASE_URL is set, so the DB-backed test must connect");
        crate::db::outbox::discard_claimable_outbox(&pool)
            .await
            .expect("clear claimable outbox residue");

        let user_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, email_verified) \
             VALUES ($1, $2, TRUE) RETURNING id",
        )
        .bind(format!(
            "csrf-expired-{}@example.com",
            uuid::Uuid::new_v4().simple()
        ))
        .bind("$unusable$oauth$")
        .fetch_one(&pool)
        .await
        .expect("insert user");

        let raw_session = format!("raw-{}", uuid::Uuid::new_v4().simple());
        let token_hash = crate::session::SessionService::hash_raw_id(&raw_session);
        sqlx::query(
            "INSERT INTO sessions \
             (id, user_id, token_hash, session_type, csrf_token, \
              created_at, last_active_at, absolute_expires_at) \
             VALUES ($1, $2, $3, 'cookie', $4, \
                     NOW() - INTERVAL '2 hours', NOW() - INTERVAL '2 hours', \
                     NOW() - INTERVAL '1 hour')",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(user_id)
        .bind(&token_hash)
        .bind(BOUND_CSRF_TOKEN)
        .execute(&pool)
        .await
        .expect("insert expired session");

        let cfg = Config {
            database_url: url,
            auth: crate::config::AppConfig {
                // No sender in this fixture.
                require_email_verification: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let cookie_name = cfg.session.cookie_name.clone();
        let dispatcher = Arc::new(crate::email::EmailDispatcher::new_blocking(
            None,
            std::time::Duration::from_secs(10),
        ));
        let state = AppState::with_dispatcher(pool.clone(), cfg, dispatcher)
            .expect("AppState::with_dispatcher");
        let app = test_router(state);

        // No pair, then the original pair: an expired session carries no
        // authority, so both proceed as anonymous like a cookie-less request.
        for with_pair in [false, true] {
            let mut cookie = format!("{cookie_name}={raw_session}");
            if with_pair {
                cookie.push_str(&format!("; csrf_token={BOUND_CSRF_TOKEN}"));
            }
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri("/test")
                .header("cookie", cookie);
            if with_pair {
                builder = builder.header("x-csrf-token", BOUND_CSRF_TOKEN);
            }
            let req = builder.body(Body::empty()).unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::OK,
                "with_pair={with_pair}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert_eq!(&body[..], b"post_ok", "with_pair={with_pair}");
        }

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .header(
                "cookie",
                format!("{cookie_name}={raw_session}; csrf_token={BOUND_CSRF_TOKEN}"),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "safe path must not issue or clear cookies without authority"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[test]
    fn csrf_middleware_paths_resolve() {
        let _ = crate::middleware::csrf::csrf_middleware;
        let _ = crate::middleware::csrf::maybe_attach_csrf_cookie;
    }
}
