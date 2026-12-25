//! Auth endpoint handlers and framework-neutral operations for the auth endpoints.
//!
//! All error responses use envelope `{"code":"...","message":"..."}`.
//! All success responses use `{"message":"..."}` or domain fields.
//! Never raw strings, never internal details.

use std::sync::Arc;

#[cfg(feature = "axum")]
use std::time::Duration;

use http::{StatusCode, header};
use uuid::Uuid;

#[cfg(feature = "axum")]
use axum::{
    Json, Router,
    extract::{Extension, State, rejection::JsonRejection},
    handler::Handler,
    http::HeaderMap,
    response::{IntoResponse, Response},
};

use crate::{
    auth::models::{
        LoginRequest, LoginResponse, MessageResponse, PasswordResetConfirmRequest,
        PasswordResetRequest, ResendVerificationRequest, SignupRequest, VerifyEmailRequest,
    },
    auth::service::{AuthServiceImpl, normalize_email},
    config::{Config, RateLimitConfig},
    db::models::Session,
    error::AppError,
    handler::{HttpReply, OpError, RequestContext, client_ip},
    ratelimit::{RateLimitRejection, RateLimiter},
    session::{
        SessionService,
        bearer::read_bearer_token,
        cookie::{
            CookieResolution, clear_csrf_cookie, clear_session_cookie,
            distinct_cookie_values_bounded, resolve_cookie, set_csrf_cookie, set_session_cookie,
        },
    },
    totp::service::TotpService,
};

#[cfg(feature = "axum")]
use crate::{
    adapter::axum::router::PeerAddr,
    error::{ConfigError, ErrorResponse},
    handler::{JsonBodyError, op_response, require_totp_key},
    state::AppState,
};

#[cfg(all(test, feature = "postgres"))]
use crate::{config::AppConfig, email::EmailDispatcher};
#[cfg(all(test, feature = "postgres"))]
use sqlx::{PgPool, postgres::PgPoolOptions};

/// Maximum distinct session credentials one logout request may present.
///
/// Browsers present only a small number of same-name cookies across paths and
/// domains plus at most one bearer token. Requests beyond the cap are rejected
/// with `SessionInvalid` before any store call.
const MAX_LOGOUT_SESSION_VALUES: usize = 8;

// ─── Shared app state for handlers ───────────────────────────────────────────

#[derive(Clone)]
pub struct AuthHandlerState {
    pub service: Arc<AuthServiceImpl>,
    pub session_service: Option<Arc<SessionService>>,
    /// Kept optional so embedders that build this state directly keep compiling;
    /// every router builder installs one and every handler enforces one.
    pub rate_limiter: Option<Arc<RateLimiter>>,
    pub config: Option<Arc<Config>>,
    /// Non-optional: a missing service must never degrade the login gate to a bypass.
    pub totp_service: Arc<TotpService>,
    /// Whether the router owning this state also mounts `/totp/verify` and
    /// `/totp/backup`. When false, a TOTP-enabled login is refused fail-closed
    /// instead of minting a challenge this router cannot redeem.
    pub totp_routes_mounted: bool,
}

impl AuthHandlerState {
    /// Proxy hops the mounted config trusts; a bare router trusts none.
    fn trust_proxy_hops(&self) -> u8 {
        self.config.as_ref().map_or(0, |cfg| cfg.trust_proxy_hops)
    }

    /// The limiter every handler enforces.
    ///
    /// Router builders install one on the state. A state assembled by hand still
    /// gets one bound to the same shared store, so no execution path is unbounded.
    /// An enabled config that fails validation is rejected instead of building a
    /// limiter with a zero window, which would admit every request.
    fn limiter(&self) -> Result<Arc<RateLimiter>, AppError> {
        if let Some(limiter) = &self.rate_limiter {
            return Ok(Arc::clone(limiter));
        }
        let config = self
            .config
            .as_ref()
            .map_or_else(RateLimitConfig::default, |cfg| cfg.rate_limit.clone());
        Ok(Arc::new(RateLimiter::with_config(
            config,
            self.service.store().shared_state_store(),
        )?))
    }
}

/// Build the limiter shared by every auth-router shape.
///
/// The cleanup task is runtime-guarded internally and exits once this limiter is
/// dropped, so a short-lived router leaves nothing running.
#[cfg(feature = "axum")]
fn build_rate_limiter(
    config: &Config,
    service: &AuthServiceImpl,
) -> Result<Arc<RateLimiter>, AppError> {
    let limiter = Arc::new(RateLimiter::with_config(
        config.rate_limit.clone(),
        service.store().shared_state_store(),
    )?);
    Arc::clone(&limiter)
        .start_cleanup_task(config.rate_limit.window().max(Duration::from_secs(60)));
    Ok(limiter)
}

/// Axum attaches the route's derived `Allow` header to this response. Setting it here
/// would shadow that value, so this handler must never advertise a method set.
#[cfg(feature = "axum")]
pub(crate) async fn method_not_allowed() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(ErrorResponse::from(&AppError::MethodNotAllowed)),
    )
}

/// Build the auth router for callers that hold only the auth service.
///
/// Builds a rate limiter from `RateLimitConfig` over the shared store, so
/// this bare router enforces the same limits as the hardened mount; an
/// invalid (zero-window) enabled config is rejected at build.
///
/// Fails at startup when `config` has no usable TOTP key. The router carries a
/// session service built from the same store and config, so a password login
/// completes and delivers its credential (session cookie or bearer token). It
/// mounts no `/totp/verify` or `/totp/backup` route, so a TOTP-enabled login
/// is refused fail-closed without minting a challenge or session: serve 2FA
/// through [`crate::handler::create_router`], which merges the TOTP routes.
#[cfg(feature = "axum")]
pub fn routes(service: Arc<AuthServiceImpl>, config: Arc<Config>) -> Result<Router, AppError> {
    config.validate().map_err(AppError::Config)?;
    config
        .totp
        .encryption_key_bytes()
        .map_err(AppError::Config)?;
    let totp_service = Arc::new(TotpService::new(
        Arc::clone(service.store()),
        Arc::clone(&config),
        Arc::clone(&service.config),
    ));
    let rate_limiter = build_rate_limiter(&config, &service)?;
    let session_service = Arc::new(SessionService::new(
        Arc::clone(service.store()),
        Arc::clone(&config),
    ));
    routes_with_state(AuthHandlerState {
        service,
        session_service: Some(session_service),
        rate_limiter: Some(rate_limiter),
        config: Some(config),
        totp_service,
        totp_routes_mounted: false,
    })
}

/// Build the auth router on top of an existing [`AppState`].
///
/// Fails at startup when the TOTP encryption key is absent or unusable. This
/// builder mounts no `/totp/verify` or `/totp/backup` route, so a TOTP-enabled
/// login is refused fail-closed; use [`crate::handler::create_router`] to serve
/// TOTP routes alongside `/login`.
#[cfg(feature = "axum")]
pub fn routes_with_app_state(state: AppState) -> Result<Router, AppError> {
    routes_with_app_state_with_totp_routes(state, false)
}

#[cfg(feature = "axum")]
pub(crate) fn routes_with_app_state_with_totp_routes(
    state: AppState,
    totp_routes_mounted: bool,
) -> Result<Router, AppError> {
    require_totp_key(Some(&state.config))?;

    let handler_state = AuthHandlerState {
        service: Arc::clone(&state.auth_service),
        session_service: Some(Arc::clone(&state.session_service)),
        rate_limiter: Some(Arc::clone(&state.rate_limiter)),
        config: Some(Arc::new(state.config.clone())),
        totp_service: Arc::clone(&state.totp_service),
        totp_routes_mounted,
    };

    let csrf_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        crate::adapter::axum::middleware::csrf_middleware,
    );
    let csrf_routes = Router::new()
        .route(
            "/logout",
            axum::routing::post(logout.layer(csrf_layer)).fallback(method_not_allowed),
        )
        .with_state(handler_state.clone());

    let public_routes = Router::new()
        .route(
            "/signup",
            axum::routing::post(signup).fallback(method_not_allowed),
        )
        .route(
            "/login",
            axum::routing::post(login).fallback(method_not_allowed),
        )
        .route(
            "/verify",
            axum::routing::post(verify_email).fallback(method_not_allowed),
        )
        .route(
            "/verify/resend",
            axum::routing::post(resend_verification).fallback(method_not_allowed),
        )
        .route(
            "/password/reset-request",
            axum::routing::post(request_password_reset).fallback(method_not_allowed),
        )
        .route(
            "/password/reset",
            axum::routing::post(reset_password).fallback(method_not_allowed),
        )
        .with_state(handler_state);

    Ok(public_routes.merge(csrf_routes))
}

/// Build the auth router from a prebuilt [`AuthHandlerState`].
///
/// Fails at startup when the state carries no config or its TOTP encryption key is absent or
/// unusable. The caller owns route composition: set
/// [`AuthHandlerState::totp_routes_mounted`] only when the mounted router also serves
/// `/totp/verify` and `/totp/backup`.
#[cfg(feature = "axum")]
pub fn routes_with_state(mut state: AuthHandlerState) -> Result<Router, AppError> {
    require_totp_key(state.config.as_deref())?;

    if state.rate_limiter.is_none() {
        let config = state
            .config
            .as_deref()
            .ok_or_else(|| {
                AppError::Config(ConfigError::InvalidValue {
                    field: "rate_limit",
                    reason: "handler state has no config",
                })
            })?
            .clone();
        state.rate_limiter = Some(build_rate_limiter(&config, &state.service)?);
    }

    Ok(Router::new()
        .route(
            "/signup",
            axum::routing::post(signup).fallback(method_not_allowed),
        )
        .route(
            "/login",
            axum::routing::post(login).fallback(method_not_allowed),
        )
        .route(
            "/logout",
            axum::routing::post(logout).fallback(method_not_allowed),
        )
        .route(
            "/verify",
            axum::routing::post(verify_email).fallback(method_not_allowed),
        )
        .route(
            "/verify/resend",
            axum::routing::post(resend_verification).fallback(method_not_allowed),
        )
        .route(
            "/password/reset-request",
            axum::routing::post(request_password_reset).fallback(method_not_allowed),
        )
        .route(
            "/password/reset",
            axum::routing::post(reset_password).fallback(method_not_allowed),
        )
        .with_state(state))
}

// ─── Error mapping helpers ────────────────────────────────────────────────────

/// Classify an Axum JSON extraction rejection into the shared body-error contract.
///
/// A payload-too-large rejection classifies as 413; every other rejection, including a
/// missing or non-JSON Content-Type, normalizes to 400. Only the rejection class and numeric
/// status are logged — the rejection message can echo submitted values.
#[cfg(feature = "axum")]
pub(crate) fn json_rejection_body_error(rejection: &JsonRejection) -> JsonBodyError {
    let status = rejection.status();
    let class = match rejection {
        JsonRejection::JsonDataError(_) => "JsonDataError",
        JsonRejection::JsonSyntaxError(_) => "JsonSyntaxError",
        JsonRejection::MissingJsonContentType(_) => "MissingJsonContentType",
        JsonRejection::BytesRejection(_) => "BytesRejection",
        _ => "JsonRejection",
    };
    tracing::debug!(
        rejection_class = class,
        status = status.as_u16(),
        "JSON parse/validation error"
    );
    JsonBodyError::from_status(status)
}

#[cfg(feature = "axum")]
pub(crate) fn json_rejection_response(rejection: JsonRejection) -> Response {
    let error = json_rejection_body_error(&rejection);
    op_response(Err(error.into()))
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

/// Map a limiter rejection to the auth error carrying its Retry-After when locked out.
///
/// The auth routes pass a cooldown to every limiter call, so their window rejections are
/// always lockouts; capacity saturation admits no attempt and has no window to advertise.
/// A bare window rejection is not emitted here on purpose — the TOTP routes advertise
/// theirs through `handler::totp::totp_rate_limit_exceeded_error`, which keeps their header
/// a statement about the rejection that produced it.
fn rate_limit_error(rejection: RateLimitRejection) -> AppError {
    if let RateLimitRejection::Lockout(secs) = rejection {
        return AppError::RateLimitExceededWithRetry(secs);
    }
    AppError::RateLimitExceeded
}

/// Consume one IP limiter attempt and map a rejection with the route's warning event.
async fn check_ip_rate_limit(
    state: &AuthHandlerState,
    ip: &str,
    key_prefix: &'static str,
) -> Result<(), AppError> {
    let limiter = state.limiter()?;
    if let Err(rejection) = limiter.check_ip(ip).await {
        tracing::warn!(
            event = "rate_limit_exceeded",
            ip = %ip,
            key_prefix = key_prefix,
        );
        return Err(rate_limit_error(rejection));
    }
    Ok(())
}

/// POST /auth/signup
///
/// Anti-enumeration: always returns 200 regardless of duplicate email.
/// Neutral signup operation; validates before the limiter is consulted.
pub async fn signup_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: SignupRequest,
) -> Result<HttpReply, OpError> {
    req.validate(&state.service.config)?;

    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    let normalized_email = normalize_email(&req.email);

    let limiter = state.limiter()?;
    if let Err(rejection) = limiter.check_dual(&ip, &normalized_email).await {
        tracing::warn!(
            event = "rate_limit_exceeded",
            ip = %ip,
            key_prefix = "signup",
        );
        return Err(rate_limit_error(rejection).into());
    }

    state.service.signup(&req.email, &req.password).await?;
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new("if this email is new, a verification link has been sent"),
    )?)
}

#[cfg(feature = "axum")]
pub async fn signup(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<SignupRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => return json_rejection_response(e),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(signup_op(&state, &ctx, req).await)
}

/// POST /auth/login
///
/// Returns 200 with `user_id` (and token if bearer) on success.
/// Sets HttpOnly session cookie and SameSite=Strict CSRF cookie for cookie sessions.
/// Returns 401 for wrong password OR unknown email (identical response — anti-enum).
/// Returns 401 when `require_email_verification = true` and email unverified.
/// Returns 429 when login rate limit is exceeded.
/// Returns 500 when no credential can be delivered: no session service, a cookie
/// session without cookie config, or a TOTP-enabled account on a router that
/// mounts no `/totp/verify` or `/totp/backup` route. A 200 always carries a
/// session cookie, a bearer token, or a 2FA challenge.
/// Neutral login operation.
pub async fn login_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: LoginRequest,
) -> Result<HttpReply, OpError> {
    req.validate()?;

    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    let user_agent = ctx
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let normalized_email = normalize_email(&req.email);

    // IP-only pre-charge: the CPU shield. A locked-out source IP never
    // reaches Argon2. The account key is deliberately not charged here:
    // charging it pre-auth would let anyone lock out a named victim from
    // rotating IPs. It is charged after a failed credential check below.
    let limiter = state.limiter()?;
    if let Err(rejection) = limiter.check_ip(&ip).await {
        tracing::warn!(
            event = "rate_limit_exceeded",
            ip = %ip,
            key_prefix = "login",
        );
        return Err(rate_limit_error(rejection).into());
    }

    let proof = match state
        .service
        .login_with_proof(&normalized_email, &req.password)
        .await
    {
        Ok(proof) => proof,
        Err(e) => {
            // Best-effort failure charge: its outcome never changes the
            // response, which stays the original error for existent and
            // nonexistent accounts alike (no oracle).
            if matches!(e, AppError::InvalidCredentials)
                && let Err(rejection) = limiter
                    .record_failed_account_attempt(&normalized_email)
                    .await
            {
                tracing::warn!(
                    event = "login_failed_account_charge_rejected",
                    key_prefix = "account",
                    rejection = %rejection,
                );
            }
            tracing::warn!(
                event = "login_failure",
                reason = "invalid_credentials",
                ip = %ip,
                user_agent = %user_agent.as_deref().unwrap_or("unknown"),
            );
            return Err(e.into());
        }
    };
    let user_id = proof.user_id;

    // Reset rate limit attempts upon successful authentication for the account only.
    if let Err(e) = limiter.reset_account(&normalized_email).await {
        tracing::warn!(event = "rate_limiter_reset_failed", error = %e);
    }

    // Second factor gate: password verified, no session until the code is accepted.
    // Fail closed: an unavailable service or lookup error aborts login, never bypasses it.
    let Some(session_service) = &state.session_service else {
        // No session service means no route to a credential: never report success,
        // and never hand out a challenge nothing here could redeem.
        tracing::error!(
            event = "login_refused",
            reason = "router_without_session_service",
            user_id = %user_id,
        );
        return Err(AppError::Internal.into());
    };

    let is_bearer = ctx
        .headers
        .get("x-auth-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("bearer"));

    let session_type = if is_bearer { "bearer" } else { "cookie" };

    // A cookie-mode credential is only delivered as a Set-Cookie, which needs the cookie
    // config: refuse before minting a session that could never reach the client.
    if !is_bearer && state.config.is_none() {
        tracing::error!(
            event = "login_refused",
            reason = "cookie_mode_without_config",
            user_id = %user_id,
        );
        return Err(AppError::Internal.into());
    }

    let outcome = issue_session_after_gate(
        session_service,
        user_id,
        &proof.credential_hash,
        session_type,
    )
    .await?;

    let (session, raw_id) = match outcome {
        PasswordLoginOutcome::SecondFactorRequired => {
            if !state.totp_routes_mounted {
                // Refuse fail-closed before minting a challenge row: this router
                // mounts no /totp/verify or /totp/backup route to redeem it.
                tracing::error!(
                    event = "login_refused",
                    reason = "totp_routes_not_mounted",
                    user_id = %user_id,
                    ip = %ip,
                );
                return Err(AppError::Internal.into());
            }
            let challenge_token = state
                .totp_service
                .generate_two_factor_token(user_id, &proof.credential_hash)
                .await
                .map_err(|e| {
                    tracing::error!(
                        error = %e,
                        user_id = %user_id,
                        "login refused: second-factor challenge could not be minted"
                    );
                    AppError::TwoFactorUnavailable
                })?;
            tracing::info!(
                target: "security_event",
                event = "two_factor_challenge_issued",
                user_id = %user_id,
                ip = %ip,
                user_agent = %user_agent.as_deref().unwrap_or("unknown"),
            );
            return Ok(HttpReply::json(
                StatusCode::OK,
                &LoginResponse::two_factor_required(challenge_token),
            )?);
        }
        PasswordLoginOutcome::Session(session, raw_id) => (session, raw_id),
    };

    tracing::info!(
        event = "session_created",
        user_id = %user_id,
        session_type = session_type,
        ip = %ip,
        user_agent = %user_agent.as_deref().unwrap_or("unknown"),
    );
    // `session_id_hash` is a SHA-256 of a 256-bit token, never the token: a correlator,
    // not a credential. Every authentication event carries it; lifecycle events do not.
    tracing::info!(
        event = "login_success",
        user_id = %user_id,
        session_type = session_type,
        ip = %ip,
        user_agent = %user_agent.as_deref().unwrap_or("unknown"),
        session_id_hash = %session.token_hash,
    );

    if is_bearer {
        return Ok(HttpReply::json(
            StatusCode::OK,
            &LoginResponse::with_token(user_id, raw_id),
        )?);
    }

    let mut reply = HttpReply::json(StatusCode::OK, &LoginResponse::new(user_id))?;
    // Cookie attachment fails closed: an encoding failure is a server-side bug (tokens are
    // hex) and becomes a 500, never an empty Set-Cookie.
    let Some(cfg) = &state.config else {
        // Unreachable after the pre-check above; kept as a fail-closed backstop.
        tracing::error!(
            event = "login_refused",
            reason = "cookie_mode_without_config",
            user_id = %user_id,
        );
        return Err(AppError::Internal.into());
    };
    reply = reply.with_header(
        header::SET_COOKIE,
        set_session_cookie(cfg.as_ref(), raw_id.as_str())?,
    );
    if let Some(csrf) = session.csrf_token.as_deref() {
        reply = reply.with_header(header::SET_COOKIE, set_csrf_cookie(cfg.as_ref(), csrf)?);
    }
    Ok(reply)
}

#[cfg(feature = "axum")]
pub async fn login(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => return json_rejection_response(e),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(login_op(&state, &ctx, req).await)
}

/// What the password login gate decided.
enum PasswordLoginOutcome {
    /// 2FA is enabled: no session was written, and the caller must mint a challenge.
    SecondFactorRequired,
    Session(Session, String),
}

/// Decide the second-factor gate and commit the session in one transaction.
///
/// `is_totp_enabled_locked` holds a share lock on the factor row for this transaction, so
/// `confirm_enrollment` — the only path that sets `enabled` — cannot commit between this read
/// and the session insert when the row exists at read time. Lock first and the activation
/// waits for the commit; activation first and this read waits, then re-reads the new value.
///
/// A missing row takes no lock, and the guarantee stops there: `enroll_totp` can create the
/// row and `confirm_enrollment` enable it between this read and the session insert, leaving a
/// password-only session. The enrollment window opens before the password check too, so a
/// login already past that gate can outrun a confirmation that started earlier. Neither is a
/// bypass: enabling 2FA does not revoke live sessions, so a session minted before activation
/// survives, exactly like any session older than the factor.
///
/// Lock order is factor row, then user row — the same order [`crate::handler::totp`]
/// redemption takes, so the two cannot deadlock.
async fn issue_session_after_gate(
    session_service: &SessionService,
    user_id: Uuid,
    credential_hash: &str,
    session_type: &str,
) -> Result<PasswordLoginOutcome, AppError> {
    let credential_hash_owned = credential_hash.to_owned();
    let session_type_owned = session_type.to_owned();
    crate::db::with_write_conflict_retry(|| {
        let credential_hash = credential_hash_owned.clone();
        let session_type = session_type_owned.clone();
        async move {
            let mut transaction = session_service.store().begin().await.map_err(|error| {
                tracing::error!(error = %error, "failed to begin the login gate transaction");
                error
            })?;

            let enabled = match transaction.totp().is_totp_enabled_locked(user_id).await {
                Ok(enabled) => enabled,
                Err(error) => {
                    let _ = transaction.rollback().await;
                    return Err(error);
                }
            };
            if enabled {
                let _ = transaction.rollback().await;
                return Ok(PasswordLoginOutcome::SecondFactorRequired);
            }

            match session_service
                .create_session_in(
                    &mut *transaction,
                    user_id,
                    Some(&credential_hash),
                    &session_type,
                )
                .await
            {
                Ok((session, raw_id)) => {
                    transaction.commit().await.map_err(|error| {
                        tracing::error!(error = %error, "failed to commit the login gate transaction");
                        error
                    })?;
                    Ok(PasswordLoginOutcome::Session(session, raw_id))
                }
                Err(error) => {
                    let _ = transaction.rollback().await;
                    Err(error)
                }
            }
        }
    })
    .await
}

/// POST /auth/logout
///
/// Revokes every distinct session presented with the request, whether it
/// arrived as a session cookie, a bearer token, or both forms at once.
/// Sessions that were not presented are unaffected. Presenting several
/// sessions signs all of them out, so anyone able to present a session can
/// also cause it to be signed out here: expect to sign in again afterwards
/// (worst case when both cookie and bearer credentials are presented).
///
/// Both cookies are cleared when CSRF middleware propagated the validated
/// session matching the presented session cookie, or when a bearer token
/// makes an ambiguous cookie's logout identifiable; otherwise the logout
/// revokes idempotently and stays 204 with no `Set-Cookie`. Two distinct
/// session cookie values without a bearer token are rejected with
/// `SessionInvalid` and nothing is revoked: without an authenticating
/// bearer the presented values are unauthenticated claims. A request
/// presenting more than eight distinct session values (cookie values plus
/// bearer) is rejected with `SessionInvalid` before any revocation. A request
/// with no session at all stays a 204 no-op with no `Set-Cookie`.
///
/// Residual: on the bare mount (`routes`/`routes_with_state`) this route has
/// no CSRF middleware, so a cross-site POST can force a logout (revocation
/// only — it cannot clear cookies). The hardened mount wraps it in
/// `csrf_middleware`; prefer that mount. There, an ambiguous session cookie
/// is rejected before this handler runs.
/// Neutral logout operation.
pub async fn logout_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    bound_session: Option<&Session>,
) -> Result<HttpReply, OpError> {
    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    let user_agent = ctx
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    tracing::info!(
        target: "security_event",
        event = "logout",
        ip = %ip,
        user_agent = %user_agent,
    );

    let cookie_name = state
        .config
        .as_ref()
        .map_or("sid", |c| c.session.cookie_name.as_str());

    let cookie_resolution = resolve_cookie(&ctx.headers, cookie_name);
    let bearer_raw_id = read_bearer_token(&ctx.headers);
    let cookie_ambiguous = matches!(cookie_resolution, CookieResolution::Ambiguous);

    let cookie_raw_id = match cookie_resolution {
        CookieResolution::Absent => None,
        CookieResolution::Unique(raw) => Some(raw),
        CookieResolution::Ambiguous => {
            tracing::warn!(event = "logout_session_cookie_ambiguous");
            // Without a bearer the presented values are unauthenticated
            // claims and nothing is revoked. With a bearer, every distinct
            // presented value is revoked below.
            if bearer_raw_id.is_none() {
                return Err(OpError::from(AppError::SessionInvalid));
            }
            None
        }
    };
    // Revocation below is unconditional on a presented credential; clearing
    // additionally requires the middleware-propagated session to match it, or
    // an identifiable bearer when the cookie cannot be resolved.
    let clears_cookies = bound_session.is_some_and(|session| {
        cookie_raw_id
            .as_deref()
            .is_some_and(|raw| session.token_hash == SessionService::hash_raw_id(raw))
    }) || (cookie_ambiguous && bearer_raw_id.is_some());

    // Every distinct presented session within the cap is revoked: each
    // distinct cookie value, plus the bearer token when it is not already
    // among them. Over-cap requests fail closed before any store work.
    let Some(cookie_values) =
        distinct_cookie_values_bounded(&ctx.headers, cookie_name, MAX_LOGOUT_SESSION_VALUES)
    else {
        return Err(OpError::from(AppError::SessionInvalid));
    };
    let mut presented_ids: Vec<String> = cookie_values.into_iter().map(str::to_owned).collect();
    if let Some(bearer) = bearer_raw_id
        && !presented_ids.contains(&bearer)
    {
        if presented_ids.len() >= MAX_LOGOUT_SESSION_VALUES {
            return Err(OpError::from(AppError::SessionInvalid));
        }
        presented_ids.push(bearer);
    }

    if presented_ids.is_empty() {
        // Unauthenticated logout: return 204 without revoking credentials or clearing
        // cookies. Emitting Set-Cookie here would enable cross-site cookie deletion attacks.
        return Ok(HttpReply::empty(StatusCode::NO_CONTENT));
    }

    // The service owns the single revocation primitive; the handler must not
    // revoke a second time through the optional session service. Attempt
    // every presented session, then surface the first store error.
    let mut first_error: Option<AppError> = None;
    for raw_id in &presented_ids {
        if let Err(error) = state.service.logout(raw_id).await
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    if let Some(error) = first_error {
        return Err(OpError::from(error));
    }

    let mut reply = HttpReply::empty(StatusCode::NO_CONTENT);
    if !clears_cookies {
        return Ok(reply);
    }
    if let Some(ref cfg) = state.config {
        let clear_cookie = clear_session_cookie(cfg.as_ref())?;
        let clear_csrf = clear_csrf_cookie(cfg.as_ref())?;
        reply = reply
            .with_header(header::SET_COOKIE, clear_cookie)
            .with_header(header::SET_COOKIE, clear_csrf);
    }
    Ok(reply)
}

#[cfg(feature = "axum")]
pub async fn logout(
    State(state): State<AuthHandlerState>,
    bound_session: Option<Extension<Session>>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Response {
    let ctx = RequestContext::new(headers, peer.0);
    let session_ref = bound_session.as_ref().map(|Extension(s)| s);
    op_response(logout_op(&state, &ctx, session_ref).await)
}

/// Neutral email verification operation: applies the IP budget, validates the token, then
/// consumes it.
pub async fn verify_email_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: VerifyEmailRequest,
) -> Result<HttpReply, OpError> {
    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    check_ip_rate_limit(state, &ip, "verify").await?;
    req.validate()?;
    state.service.verify_email(&req.token).await?;
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new("email verified"),
    )?)
}

/// POST /auth/verify
///
/// Consumes a 64-char hex email verification token.
#[cfg(feature = "axum")]
pub async fn verify_email(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<VerifyEmailRequest>, JsonRejection>,
) -> Response {
    let ctx = RequestContext::new(headers, peer.0);
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => {
            let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
            if let Err(error) = check_ip_rate_limit(&state, &ip, "verify").await {
                return op_response(Err(error.into()));
            }
            return json_rejection_response(e);
        }
    };
    op_response(verify_email_op(&state, &ctx, req).await)
}

/// Neutral resend operation: applies the resend budgets, then reissues the verification link.
///
/// Anti-enumeration: the response is identical whether or not the address is registered.
pub async fn resend_verification_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: ResendVerificationRequest,
) -> Result<HttpReply, OpError> {
    req.validate()?;

    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    let normalized_email = normalize_email(&req.email);

    let limiter = state.limiter()?;
    if let Err(rejection) = limiter
        .check_verification_resend(&ip, &normalized_email)
        .await
    {
        tracing::warn!(
            event = "rate_limit_exceeded",
            ip = %ip,
            key_prefix = "verification_resend",
        );
        return Err(rate_limit_error(rejection).into());
    }

    let user_agent = ctx
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    tracing::info!(
        target: "security_event",
        event = "verification_resend_requested",
        ip = %ip,
        user_agent = %user_agent,
    );

    state.service.resend_verification(&req.email).await?;
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new(
            "if an account with that email exists, a verification link has been sent",
        ),
    )?)
}

/// POST /auth/verify/resend
///
/// Reissues the email verification link for the given address.
#[cfg(feature = "axum")]
pub async fn resend_verification(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<ResendVerificationRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => return json_rejection_response(e),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(resend_verification_op(&state, &ctx, req).await)
}

/// POST /auth/password/reset-request
///
/// Anti-enumeration: always returns 200 regardless of account existence.
/// Neutral password reset request operation.
pub async fn request_password_reset_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: PasswordResetRequest,
) -> Result<HttpReply, OpError> {
    req.validate()?;

    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    let normalized_email = normalize_email(&req.email);

    let limiter = state.limiter()?;
    if let Err(rejection) = limiter.check_password_reset(&ip, &normalized_email).await {
        tracing::warn!(
            event = "rate_limit_exceeded",
            ip = %ip,
            key_prefix = "password_reset_request",
        );
        return Err(rate_limit_error(rejection).into());
    }

    let user_agent = ctx
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    tracing::info!(
        target: "security_event",
        event = "password_reset_requested",
        ip = %ip,
        user_agent = %user_agent,
    );

    state.service.request_password_reset(&req.email).await?;
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new(
            "if an account with that email exists, a password reset link has been sent",
        ),
    )?)
}

#[cfg(feature = "axum")]
pub async fn request_password_reset(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<PasswordResetRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => return json_rejection_response(e),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(request_password_reset_op(&state, &ctx, req).await)
}

/// POST /auth/password/reset
///
/// Consumes a reset token and sets a new password.
/// Neutral password reset confirmation operation.
pub async fn reset_password_op(
    state: &AuthHandlerState,
    ctx: &RequestContext,
    req: PasswordResetConfirmRequest,
) -> Result<HttpReply, OpError> {
    let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
    check_ip_rate_limit(state, &ip, "password_reset").await?;

    req.validate(&state.service.config)?;

    state
        .service
        .reset_password(&req.token, &req.new_password)
        .await?;
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new("password reset successful"),
    )?)
}

#[cfg(feature = "axum")]
pub async fn reset_password(
    State(state): State<AuthHandlerState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<PasswordResetConfirmRequest>, JsonRejection>,
) -> Response {
    let ctx = RequestContext::new(headers, peer.0);
    let Json(req) = match body {
        Ok(b) => b,
        Err(e) => {
            let ip = client_ip(&ctx.headers, ctx.peer, state.trust_proxy_hops());
            if let Err(error) = check_ip_rate_limit(&state, &ip, "password_reset").await {
                return op_response(Err(error.into()));
            }
            return json_rejection_response(e);
        }
    };
    op_response(reset_password_op(&state, &ctx, req).await)
}

#[cfg(all(test, feature = "postgres"))]
fn create_test_state_with_pool(pool: PgPool) -> AuthHandlerState {
    let config = Arc::new(AppConfig {
        argon2_m_cost: 19456,
        argon2_t_cost: 2,
        argon2_p_cost: 1,
        password_min_len: 8,
        password_max_len: 128,
        // No sender in this fixture: handler tests assert HTTP shapes, not mail.
        require_email_verification: false,
        ..Default::default()
    });
    // Blocking mode is worker-free. A detached dispatcher would spawn the production
    // worker on the real schema, and that worker rewrites `email_outbox` every poll
    // tick without holding `crate::db::DB_TEST_LOCK`. These tests assert HTTP shapes
    // and never deliver, so inline mode costs nothing and removes the writer.
    let dispatcher = Arc::new(EmailDispatcher::new_blocking(
        None,
        std::time::Duration::from_secs(10),
    ));
    let store: Arc<dyn crate::db::DatabaseStore> =
        Arc::new(crate::db::postgres::PostgresStore::new(pool));
    let service = Arc::new(
        AuthServiceImpl::new(store, Arc::clone(&config), dispatcher).expect("test service"),
    );
    let totp_service = Arc::new(TotpService::new(
        Arc::clone(service.store()),
        Arc::new(Config::default()),
        config,
    ));
    AuthHandlerState {
        service,
        session_service: None,
        rate_limiter: Some(Arc::new(
            RateLimiter::with_config(
                RateLimitConfig::default(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        )),
        config: None,
        totp_service,
        totp_routes_mounted: false,
    }
}

#[cfg(all(test, feature = "postgres"))]
fn create_test_state_with_url(db_url: Option<&str>) -> AuthHandlerState {
    let db_url = db_url.unwrap_or("postgres://localhost/test");
    // Handler auth tests only assert request validation, status codes, and early
    // returns without executing DB queries. `connect_lazy` creates an unestablished
    // pool that only attempts connection on query execution, making the fallback
    // safe for offline unit tests while fail-fast behavior is preserved if any
    // handler unexpectedly queries the DB.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy(db_url)
        .expect("failed to create test pool");
    create_test_state_with_pool(pool)
}

#[cfg(all(test, feature = "postgres"))]
fn create_test_state() -> AuthHandlerState {
    create_test_state_with_url(std::env::var("DATABASE_URL").ok().as_deref())
}

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::*;
    #[cfg(feature = "postgres")]
    use crate::email::EmailDispatcher;
    use crate::error::ErrorCode;
    use axum::body::to_bytes;
    #[cfg(feature = "postgres")]
    use sqlx::PgPool;

    #[cfg(feature = "postgres")]
    fn test_config_with_totp_key() -> Arc<Config> {
        Arc::new(Config {
            totp: crate::config::TotpConfig {
                encryption_key: Some("00".repeat(32)),
                ..crate::config::TotpConfig::default()
            },
            ..Config::default()
        })
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn create_test_state_succeeds_without_database_url() {
        let state = create_test_state_with_url(None);
        assert!(state.session_service.is_none());
        assert!(
            state.rate_limiter.is_some(),
            "a handler state must never omit its limiter"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn limiter_rejects_an_invalid_rate_limit_config() {
        let mut state = create_test_state();
        state.rate_limiter = None;
        state.config = Some(Arc::new(Config {
            rate_limit: crate::config::RateLimitConfig {
                enabled: true,
                max_attempts: 10,
                window_secs: 0,
                login_cooldown_secs: 300,
            },
            ..Config::default()
        }));

        assert!(
            matches!(
                state.limiter(),
                Err(AppError::Config(crate::error::ConfigError::InvalidValue {
                    field: "window_secs",
                    ..
                }))
            ),
            "an enabled rate-limit config with a zero window must be rejected"
        );

        state.config = Some(Arc::new(Config {
            rate_limit: crate::config::RateLimitConfig {
                enabled: false,
                max_attempts: 0,
                window_secs: 0,
                login_cooldown_secs: 0,
            },
            ..Config::default()
        }));
        assert!(state.limiter().is_ok(), "a disabled config may hold zeros");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn routes_reject_a_config_without_a_totp_key() {
        let state = create_test_state();
        let result = routes(state.service, Arc::new(Config::default()));

        assert!(
            matches!(result, Err(AppError::Config(_))),
            "a keyless config must fail at startup, not at the first challenge"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_handler_rejects_empty_credentials_without_db() {
        let state = create_test_state();
        let payload = LoginRequest {
            email: String::new(),
            password: String::new(),
        };

        let resp = login(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidCredentials);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_handler_rejects_invalid_password_without_db() {
        let state = create_test_state();
        let payload = SignupRequest {
            email: "valid@example.com".to_string(),
            password: format!("s_{}", uuid::Uuid::new_v4().simple())[..5].to_string(),
        };

        let resp = signup(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::PasswordTooShort);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn verify_email_handler_rejects_invalid_token_without_db() {
        let state = create_test_state();
        let payload = VerifyEmailRequest {
            token: "not-a-valid-hex-token".to_string(),
        };

        let resp = verify_email(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidToken);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_handler_rejects_invalid_email_without_db() {
        let state = create_test_state();
        let payload = PasswordResetRequest {
            email: "invalid-email".to_string(),
        };

        let resp = request_password_reset(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidEmail);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn reset_password_handler_rejects_invalid_token_without_db() {
        let state = create_test_state();
        let payload = PasswordResetConfirmRequest {
            token: "short-token".to_string(),
            new_password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };

        let resp = reset_password(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidToken);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_handler_returns_no_content() {
        let state = create_test_state();
        let resp = logout(State(state), None, HeaderMap::new(), PeerAddr(None)).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_handler_propagates_revocation_error() {
        let state =
            create_test_state_with_url(Some("postgres://postgres:postgres@127.0.0.1:1/postgres"));

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer test-token"),
        );

        let resp = logout(State(state), None, headers, PeerAddr(None)).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn malformed_json_body_returns_400_validation_error() {
        use tower::ServiceExt;
        let app = routes(create_test_state().service, test_config_with_totp_key()).expect("routes");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/signup")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{not valid json"))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert_eq!(err.message, "Invalid request body");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn json_rejection_normalizes_missing_and_non_json_content_type_to_400() {
        use tower::ServiceExt;

        for content_type in [None, Some("text/plain")] {
            let app =
                routes(create_test_state().service, test_config_with_totp_key()).expect("routes");
            let mut builder = axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/signup");
            if let Some(content_type) = content_type {
                builder = builder.header("content-type", content_type);
            }
            let req = builder.body(axum::body::Body::from("{}")).unwrap();

            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{content_type:?}");

            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, ErrorCode::ValidationError);
            assert_eq!(err.message, "Invalid request body");
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn route_method_not_allowed_returns_405_json_envelope() {
        use tower::ServiceExt;
        let app = routes(create_test_state().service, test_config_with_totp_key()).expect("routes");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/signup")
            .body(axum::body::Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST")
        );

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::MethodNotAllowed);
        assert_eq!(err.message, "Method not allowed");
    }

    #[tokio::test]
    async fn route_method_not_allowed_derives_allow_from_the_method_router() {
        use tower::ServiceExt;

        let app: Router = Router::new()
            .route(
                "/post-only",
                axum::routing::post(|| async { StatusCode::OK }).fallback(method_not_allowed),
            )
            .route(
                "/get-and-post",
                axum::routing::get(|| async { StatusCode::OK })
                    .post(|| async { StatusCode::OK })
                    .fallback(method_not_allowed),
            );

        for (uri, expected_allow) in [("/post-only", "POST"), ("/get-and-post", "GET,HEAD,POST")] {
            let req = axum::http::Request::builder()
                .method(axum::http::Method::PUT)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(
                resp.headers()
                    .get(header::ALLOW)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_allow),
                "{uri}: Allow must reflect the route's method set"
            );

            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, ErrorCode::MethodNotAllowed);
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_handler_rate_limits_and_normalizes_email() {
        // This harness's lazy-pool service returns infrastructure errors
        // rather than InvalidCredentials, so the post-failure account
        // charge is proven at limiter level and in session integration
        // tests, not here. Both legs below prove the IP gate only.
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 2,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let attempt = |email: &str| {
            Ok(Json(LoginRequest {
                email: email.to_string(),
                password: "wrong-password".to_string(),
            }))
        };

        // Leg (i): same peer still 429s at the IP budget, with Retry-After.
        // Email normalization is exercised by the mixed-case variants.
        for email in [" User@Example.COM ", "user@example.com"] {
            let _ = login(
                State(state.clone()),
                HeaderMap::new(),
                PeerAddr(None),
                attempt(email),
            )
            .await;
        }
        let resp = login(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            attempt("USER@EXAMPLE.COM"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::RateLimitExceeded);

        // Leg (ii): distinct peers against one email never produce 429
        // for a later distinct-peer attempt, even past max_attempts.
        for n in 1..=4 {
            let peer = PeerAddr(Some(format!("198.51.100.{n}:4000").parse().unwrap()));
            let resp = login(
                State(state.clone()),
                HeaderMap::new(),
                peer,
                attempt("victim@example.com"),
            )
            .await;
            assert_ne!(
                resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "distinct-peer attempt {n} must not be account-rate-limited"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_handler_rate_limits_dual_key() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let payload = SignupRequest {
            email: "victim@example.com".to_string(),
            password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };

        let first_peer = PeerAddr(Some("198.51.100.1:4000".parse().unwrap()));
        let _ = signup(
            State(state.clone()),
            HeaderMap::new(),
            first_peer,
            Ok(Json(payload.clone())),
        )
        .await;

        // Distinct IP with the same email must be rate limited by account key
        let second_peer = PeerAddr(Some("198.51.100.2:4000".parse().unwrap()));
        let resp = signup(
            State(state.clone()),
            HeaderMap::new(),
            second_peer,
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        // Same original IP with a different email must be rate limited by IP key
        let payload_other = SignupRequest {
            email: "other@example.com".to_string(),
            password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };
        let resp_ip = signup(
            State(state),
            HeaderMap::new(),
            first_peer,
            Ok(Json(payload_other)),
        )
        .await;
        assert_eq!(resp_ip.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp_ip.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_handler_rate_limits_canonical_email_forms() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        // Decomposed and precomposed forms name one account.
        let first = SignupRequest {
            email: "CAFE\u{301}@EXAMPLE.COM".to_string(),
            password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };
        let first_peer = PeerAddr(Some("198.51.100.20:4000".parse().unwrap()));
        let _ = signup(
            State(state.clone()),
            HeaderMap::new(),
            first_peer,
            Ok(Json(first)),
        )
        .await;

        let second = SignupRequest {
            email: "caf\u{e9}@example.com".to_string(),
            password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };
        let second_peer = PeerAddr(Some("198.51.100.21:4000".parse().unwrap()));
        let resp = signup(
            State(state),
            HeaderMap::new(),
            second_peer,
            Ok(Json(second)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn verify_email_handler_rate_limits_ip() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let dynamic_token = format!(
            "{:032x}{:032x}",
            uuid::Uuid::new_v4().as_u128(),
            uuid::Uuid::new_v4().as_u128()
        );
        let payload = VerifyEmailRequest {
            token: dynamic_token,
        };

        let first = verify_email(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload.clone())),
        )
        .await;
        assert_ne!(
            first.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "one request must consume one limiter attempt"
        );

        let resp = verify_email(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_handler_rate_limits_dual_key() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let payload = PasswordResetRequest {
            email: "target@example.com".to_string(),
        };

        let first_peer = PeerAddr(Some("198.51.100.10:4000".parse().unwrap()));
        let _ = request_password_reset(
            State(state.clone()),
            HeaderMap::new(),
            first_peer,
            Ok(Json(payload.clone())),
        )
        .await;

        // Distinct IP with same email must hit reset_account rate limit
        let second_peer = PeerAddr(Some("198.51.100.11:4000".parse().unwrap()));
        let resp = request_password_reset(
            State(state),
            HeaderMap::new(),
            second_peer,
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_canonical_forms_share_key() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        // Decomposed and precomposed forms name one account.
        let first = PasswordResetRequest {
            email: "CAFE\u{301}@EXAMPLE.COM".to_string(),
        };
        let first_peer = PeerAddr(Some("198.51.100.22:4000".parse().unwrap()));
        let _ = request_password_reset(
            State(state.clone()),
            HeaderMap::new(),
            first_peer,
            Ok(Json(first)),
        )
        .await;

        let second = PasswordResetRequest {
            email: "caf\u{e9}@example.com".to_string(),
        };
        let second_peer = PeerAddr(Some("198.51.100.23:4000".parse().unwrap()));
        let resp = request_password_reset(
            State(state),
            HeaderMap::new(),
            second_peer,
            Ok(Json(second)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn reset_password_handler_rate_limits_ip() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let dynamic_token = format!(
            "{:032x}{:032x}",
            uuid::Uuid::new_v4().as_u128(),
            uuid::Uuid::new_v4().as_u128()
        );
        let payload = PasswordResetConfirmRequest {
            token: dynamic_token,
            new_password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };

        let first = reset_password(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload.clone())),
        )
        .await;
        assert_ne!(
            first.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "one request must consume one limiter attempt"
        );

        let resp = reset_password(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_clears_session_and_csrf_cookies() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool);
        let config = Config::default();
        state.config = Some(Arc::new(config));

        let raw_id = "mock_session_id";
        let now = chrono::Utc::now();
        let session = Session {
            id: uuid::Uuid::new_v4(),
            user_id: uuid::Uuid::new_v4(),
            token_hash: SessionService::hash_raw_id(raw_id),
            created_at: now,
            last_active_at: now,
            absolute_expires_at: now,
            session_type: "cookie".to_string(),
            csrf_token: None,
        };

        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, format!("sid={raw_id}").parse().unwrap());
        let resp = logout(
            State(state),
            Some(Extension(session)),
            headers,
            PeerAddr(None),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let cookies: Vec<_> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|h| h.to_str().unwrap().to_string())
            .collect();

        assert_eq!(cookies.len(), 2);
        assert!(
            cookies
                .iter()
                .any(|c| c.contains("sid=") && c.contains("Max-Age=0"))
        );
        assert!(
            cookies
                .iter()
                .any(|c| c.contains("csrf_token=") && c.contains("Max-Age=0"))
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_with_dead_session_cookie_does_not_clear_cookies() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool);
        state.config = Some(Arc::new(Config::default()));

        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "sid=mock_session_id".parse().unwrap());
        let resp = logout(State(state), None, headers, PeerAddr(None)).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(!resp.headers().contains_key(header::SET_COOKIE));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_unauthenticated_does_not_clear_cookies() {
        let mut state = create_test_state();
        let config = Config::default();
        state.config = Some(Arc::new(config));

        let resp = logout(State(state), None, HeaderMap::new(), PeerAddr(None)).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(!resp.headers().contains_key(header::SET_COOKIE));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn resend_verification_route_is_mounted_on_both_routers() {
        use tower::ServiceExt;

        let mut config = Config::default();
        config.auth.require_email_verification = false;
        config.totp.encryption_key = Some("00".repeat(crate::config::TOTP_ENCRYPTION_KEY_BYTES));
        let config = Arc::new(config);

        let state = create_test_state();
        let bare = routes(state.service.clone(), Arc::clone(&config)).expect("bare routes");
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let app_state = AppState::with_configs_and_dispatcher(
            pool,
            config.as_ref().clone(),
            Some(Arc::new(EmailDispatcher::new_blocking(
                None,
                std::time::Duration::from_secs(10),
            ))),
        )
        .expect("valid test AppState");
        let hardened = routes_with_app_state(app_state).expect("hardened routes");

        for (mount, router) in [("bare", bare), ("hardened", hardened)] {
            let req = axum::http::Request::builder()
                .method(axum::http::Method::GET)
                .uri("/verify/resend")
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{mount} mount must serve POST /verify/resend"
            );
            assert_eq!(
                resp.headers().get(header::ALLOW).unwrap(),
                "POST",
                "{mount} mount"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_unsupported_methods_return_405() {
        use tower::ServiceExt;
        let pool = sqlx::PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let mut config = Config {
            totp: crate::config::TotpConfig {
                encryption_key: Some("00".repeat(crate::config::TOTP_ENCRYPTION_KEY_BYTES)),
                ..crate::config::TotpConfig::default()
            },
            ..Config::default()
        };
        config.auth.require_email_verification = false;
        let app_state = AppState::with_configs_and_dispatcher(
            pool,
            config,
            // Worker-free, like `create_test_state`: the default dispatcher would spawn the
            // production outbox worker against whatever the lazy pool resolves to.
            Some(Arc::new(EmailDispatcher::new_blocking(
                None,
                std::time::Duration::from_secs(10),
            ))),
        )
        .expect("valid test AppState");
        let app = routes_with_app_state(app_state).expect("keyed config builds the auth router");

        for method in [
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::GET,
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri("/logout")
                .header(header::COOKIE, "sid=mock_session_id")
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "POST");
        }

        let post_req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, "sid=mock_session_id")
            .body(axum::body::Body::empty())
            .unwrap();
        // The session cookie's store is unresolvable here (lazy pool, no such
        // database/user): classification runs before the pair check and an
        // uninspectable session fails closed as 500. A bound session with no
        // pair still returns `CsrfTokenMissing` — see the CSRF middleware tests.
        let post_resp = app.oneshot(post_req).await.unwrap();
        assert_eq!(post_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(post_resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::InternalError);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn signup_validation_runs_before_rate_limiter() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let payload = SignupRequest {
            email: "valid@example.com".to_string(),
            password: format!("s_{}", uuid::Uuid::new_v4().simple())[..5].to_string(),
        };

        let resp = signup(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // The invalid attempt must not have spent the single budget slot: a valid
        // attempt is admitted by the limiter (non-429; its service outcome is
        // DB-bound), and the next identical attempt is limited.
        let valid = SignupRequest {
            email: "valid@example.com".to_string(),
            password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };
        let admitted = signup(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid.clone())),
        )
        .await;
        assert_ne!(admitted.status(), StatusCode::TOO_MANY_REQUESTS);
        let limited = signup(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid)),
        )
        .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn request_password_reset_validation_runs_before_rate_limiter() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        let payload = PasswordResetRequest {
            email: "invalid-email".to_string(),
        };

        let resp = request_password_reset(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(payload)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // The invalid attempt must not have spent the single budget slot: a valid
        // attempt is admitted by the limiter (non-429; its service outcome is
        // DB-bound), and the next identical attempt is limited.
        let valid = PasswordResetRequest {
            email: "valid@example.com".to_string(),
        };
        let admitted = request_password_reset(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid.clone())),
        )
        .await;
        assert_ne!(admitted.status(), StatusCode::TOO_MANY_REQUESTS);
        let limited = request_password_reset(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid)),
        )
        .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn verification_resend_validation_runs_before_rate_limiter() {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                crate::config::RateLimitConfig {
                    enabled: true,
                    max_attempts: 1,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);

        for invalid in ["invalid-email", "missing@", "@missing.com", "  "] {
            let resp = resend_verification(
                State(state.clone()),
                HeaderMap::new(),
                PeerAddr(None),
                Ok(Json(ResendVerificationRequest {
                    email: invalid.to_string(),
                })),
            )
            .await;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "invalid email {invalid:?} must be rejected as validation"
            );
        }

        // Invalid attempts must not spend the single budget slot: a valid attempt
        // is admitted (non-429), and the next identical attempt is limited.
        let valid = ResendVerificationRequest {
            email: "valid@example.com".to_string(),
        };
        let admitted = resend_verification(
            State(state.clone()),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid.clone())),
        )
        .await;
        assert_ne!(admitted.status(), StatusCode::TOO_MANY_REQUESTS);
        let limited = resend_verification(
            State(state),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(valid)),
        )
        .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// Returns a real pool on the shared test schema, or skips loudly outside CI.
    #[cfg(feature = "postgres")]
    async fn db_test_pool() -> Option<PgPool> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) => url,
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
                );
                eprintln!("SKIP: DB-backed handler tests need DATABASE_URL");
                return None;
            }
        };
        Some(
            crate::db::init_pool_with_options(
                &url,
                crate::db::DbPoolOptions {
                    max_connections: 2,
                    min_connections: 1,
                    ..Default::default()
                },
            )
            .await
            .expect("DATABASE_URL is set, so the DB-backed test must connect"),
        )
    }

    /// Inserts a verified user whose hash matches `config`'s Argon2 parameters.
    #[cfg(feature = "postgres")]
    async fn seed_verified_user(pool: &PgPool, config: &AppConfig) -> (Uuid, String, String) {
        use sqlx::Row;

        let email = format!("login_{}@example.com", Uuid::new_v4());
        let password = format!("Secure-{}!Aa1", Uuid::new_v4());
        let hash = crate::crypto::argon2::hash_password(&password, config).unwrap();
        let row = sqlx::query(
            "INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(&email)
        .bind(&hash)
        .fetch_one(pool)
        .await
        .unwrap();
        (row.get("id"), email, password)
    }

    #[cfg(feature = "postgres")]
    fn login_context() -> RequestContext {
        RequestContext::new(HeaderMap::new(), None)
    }

    /// The bare mount used to answer a correct password with 200 and no credential.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_login_mount_delivers_a_session_cookie() {
        use tower::ServiceExt;

        let Some(pool) = db_test_pool().await else {
            return;
        };
        let state = create_test_state_with_pool(pool.clone());
        let (_user_id, email, password) = seed_verified_user(&pool, &state.service.config).await;

        let config = Config {
            totp: crate::config::TotpConfig {
                encryption_key: Some("00".repeat(crate::config::TOTP_ENCRYPTION_KEY_BYTES)),
                ..crate::config::TotpConfig::default()
            },
            rate_limit: crate::config::RateLimitConfig {
                enabled: false,
                ..crate::config::RateLimitConfig::default()
            },
            ..Config::default()
        };
        let cookie_name = config.session.cookie_name.clone();
        let app = routes(state.service.clone(), Arc::new(config)).expect("bare routes");

        let resp = app
            .oneshot(post_json(
                "/login",
                &unique_peer_ip(),
                serde_json::json!({ "email": email, "password": password }),
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookies: Vec<String> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        assert!(
            set_cookies
                .iter()
                .any(|cookie| cookie.starts_with(&format!("{cookie_name}="))),
            "a 200 login must deliver its session cookie: {set_cookies:?}"
        );
    }

    /// Direct callers of `login_op` get the same guarantee: a login that cannot
    /// route a credential is an error, never a 200.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_op_never_succeeds_without_a_session_service() {
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool.clone());
        let (_user_id, email, password) = seed_verified_user(&pool, &state.service.config).await;
        state.session_service = None;

        let result = login_op(&state, &login_context(), LoginRequest { email, password }).await;

        assert!(
            result.is_err(),
            "a login that cannot issue a credential must not report success"
        );
    }

    /// Cookie mode without cookie config used to return 200 with no Set-Cookie
    /// (and a live session row nobody could use).
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_op_cookie_mode_requires_config_and_mints_nothing() {
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool.clone());
        let (user_id, email, password) = seed_verified_user(&pool, &state.service.config).await;
        state.session_service = Some(Arc::new(SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        )));
        state.config = None;

        let result = login_op(&state, &login_context(), LoginRequest { email, password }).await;

        assert!(result.is_err(), "cookie mode without config must fail");
        let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            sessions, 0,
            "no session may be minted without a deliverable"
        );
    }

    /// Bearer mode delivers the token in the body, so it needs no cookie config.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn login_op_bearer_mode_returns_the_token_without_config() {
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool.clone());
        let (_user_id, email, password) = seed_verified_user(&pool, &state.service.config).await;
        state.session_service = Some(Arc::new(SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        )));
        state.config = None;

        let mut headers = HeaderMap::new();
        headers.insert("x-auth-type", "bearer".parse().unwrap());
        let ctx = RequestContext::new(headers, None);

        let reply = login_op(&state, &ctx, LoginRequest { email, password })
            .await
            .expect("bearer login delivers its token");

        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert!(
            body["token"]
                .as_str()
                .is_some_and(|token| !token.is_empty()),
            "bearer login must return the token in the body: {body}"
        );
    }

    /// A rate-limit config with one trusted proxy hop so each test can isolate its IP key.
    #[cfg(feature = "postgres")]
    fn limited_config(max_attempts: u32) -> Config {
        Config {
            auth: crate::config::AppConfig {
                // Fixtures built from this config carry no email sender.
                require_email_verification: false,
                ..Default::default()
            },
            totp: crate::config::TotpConfig {
                encryption_key: Some("00".repeat(crate::config::TOTP_ENCRYPTION_KEY_BYTES)),
                ..crate::config::TotpConfig::default()
            },
            rate_limit: RateLimitConfig {
                enabled: true,
                max_attempts,
                window_secs: 60,
                login_cooldown_secs: 300,
            },
            trust_proxy_hops: 1,
            ..Config::default()
        }
    }

    /// A forwarded IP unique to this call keeps one test's budget out of another's.
    #[cfg(feature = "postgres")]
    fn unique_peer_ip() -> String {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        format!("10.{}.{}.{}", bytes[0], bytes[1], bytes[2])
    }

    #[cfg(feature = "postgres")]
    fn state_with_in_memory_limiter(max_attempts: u32) -> AuthHandlerState {
        let mut state = create_test_state();
        state.config = Some(Arc::new(limited_config(max_attempts)));
        state.rate_limiter = Some(Arc::new(
            RateLimiter::with_config(
                RateLimitConfig {
                    enabled: true,
                    max_attempts,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        ));
        state
    }

    #[cfg(feature = "postgres")]
    fn router_with_in_memory_limiter(max_attempts: u32) -> Router {
        routes_with_state(state_with_in_memory_limiter(max_attempts)).expect("auth routes")
    }

    #[cfg(feature = "postgres")]
    fn body_rejection_request(
        uri: &str,
        ip: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(uri)
            .header("x-forwarded-for", ip);
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        builder
            .body(axum::body::Body::from(body.as_bytes().to_vec()))
            .unwrap()
    }

    #[cfg(feature = "postgres")]
    async fn assert_body_rejections_charge_ip_limiter(uri: &str) {
        use tower::ServiceExt;

        let app = router_with_in_memory_limiter(1);
        let variants: [(Option<&str>, &str); 3] = [
            (Some("application/json"), "{not valid json"),
            (None, "{}"),
            (Some("text/plain"), "{}"),
        ];

        for (content_type, body) in variants {
            let ip = unique_peer_ip();

            let first = app
                .clone()
                .oneshot(body_rejection_request(uri, &ip, content_type, body))
                .await
                .unwrap();
            assert_eq!(
                first.status(),
                StatusCode::BAD_REQUEST,
                "{uri} {content_type:?}: body rejection"
            );
            let err: ErrorResponse =
                serde_json::from_slice(&to_bytes(first.into_body(), 1024).await.unwrap()).unwrap();
            assert_eq!(err.code, ErrorCode::ValidationError);
            assert_eq!(err.message, "Invalid request body");

            let second = app
                .clone()
                .oneshot(body_rejection_request(uri, &ip, content_type, body))
                .await
                .unwrap();
            assert_eq!(
                second.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "{uri} {content_type:?}: exhausted IP"
            );
            assert!(second.headers().contains_key(header::RETRY_AFTER));
            let err: ErrorResponse =
                serde_json::from_slice(&to_bytes(second.into_body(), 1024).await.unwrap()).unwrap();
            assert_eq!(err.code, ErrorCode::RateLimitExceeded);
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn verify_body_rejections_charge_ip_limiter() {
        assert_body_rejections_charge_ip_limiter("/verify").await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn reset_password_body_rejections_charge_ip_limiter() {
        assert_body_rejections_charge_ip_limiter("/password/reset").await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn verify_oversized_body_charges_ip_limiter() {
        use axum::extract::DefaultBodyLimit;
        use tower::ServiceExt;

        let app = Router::new()
            .route(
                "/verify",
                axum::routing::post(verify_email).layer(DefaultBodyLimit::max(64)),
            )
            .with_state(state_with_in_memory_limiter(1));
        let ip = unique_peer_ip();
        let oversized = format!("{{\"token\":\"{}\"}}", "a".repeat(200));

        let first = app
            .clone()
            .oneshot(body_rejection_request(
                "/verify",
                &ip,
                Some("application/json"),
                &oversized,
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let err: ErrorResponse =
            serde_json::from_slice(&to_bytes(first.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert_eq!(err.message, "Request body too large");

        let second = app
            .oneshot(body_rejection_request(
                "/verify",
                &ip,
                Some("application/json"),
                &oversized,
            ))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key(header::RETRY_AFTER));
    }

    #[cfg(feature = "postgres")]
    fn post_json(
        uri: &str,
        ip: &str,
        body: serde_json::Value,
    ) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", ip)
            .body(axum::body::Body::from(body.to_string()))
            .unwrap()
    }

    /// Drives the bare router past a one-shot budget and asserts the 429 envelope.
    #[cfg(feature = "postgres")]
    async fn assert_bare_route_is_rate_limited(uri: &str, body: serde_json::Value) {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let state = create_test_state_with_pool(pool);
        let app = routes(state.service, Arc::new(limited_config(1))).expect("bare routes");
        let ip = unique_peer_ip();

        let first = app
            .clone()
            .oneshot(post_json(uri, &ip, body.clone()))
            .await
            .unwrap();
        assert_ne!(
            first.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{uri}: first attempt must be admitted"
        );

        let second = app.oneshot(post_json(uri, &ip, body)).await.unwrap();
        assert_eq!(
            second.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{uri}: second attempt must be limited on the bare router"
        );
        assert!(
            second.headers().contains_key(header::RETRY_AFTER),
            "{uri}: a lockout rejection must advertise Retry-After"
        );
        let err: ErrorResponse =
            serde_json::from_slice(&to_bytes(second.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(err.code, ErrorCode::RateLimitExceeded);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_login_is_rate_limited() {
        assert_bare_route_is_rate_limited(
            "/login",
            serde_json::json!({
                "email": format!("bare_login_{}@example.com", uuid::Uuid::new_v4()),
                "password": "wrong-password",
            }),
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_signup_is_rate_limited() {
        assert_bare_route_is_rate_limited(
            "/signup",
            serde_json::json!({
                "email": format!("bare_signup_{}@example.com", uuid::Uuid::new_v4()),
                "password": format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            }),
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_verification_resend_is_rate_limited() {
        assert_bare_route_is_rate_limited(
            "/verify/resend",
            serde_json::json!({
                "email": format!("bare_resend_{}@example.com", uuid::Uuid::new_v4()),
            }),
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_password_reset_request_is_rate_limited() {
        assert_bare_route_is_rate_limited(
            "/password/reset-request",
            serde_json::json!({
                "email": format!("bare_reset_{}@example.com", uuid::Uuid::new_v4()),
            }),
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_password_reset_is_rate_limited() {
        let token = format!(
            "{:032x}{:032x}",
            uuid::Uuid::new_v4().as_u128(),
            uuid::Uuid::new_v4().as_u128()
        );
        assert_bare_route_is_rate_limited(
            "/password/reset",
            serde_json::json!({
                "token": token,
                "new_password": format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            }),
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_and_hardened_routers_share_one_limiter_budget() {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let config = limited_config(1);
        let state = create_test_state_with_pool(pool.clone());
        let bare = routes(state.service, Arc::new(config.clone())).expect("bare routes");
        let app_state = AppState::with_configs_and_dispatcher(
            pool,
            config,
            Some(Arc::new(EmailDispatcher::new_blocking(
                None,
                std::time::Duration::from_secs(10),
            ))),
        )
        .expect("valid test AppState");
        let hardened = routes_with_app_state(app_state).expect("hardened routes");

        let ip = unique_peer_ip();
        let body = serde_json::json!({
            "email": format!("shared_{}@example.com", uuid::Uuid::new_v4()),
            "password": "wrong-password",
        });

        let first = bare
            .oneshot(post_json("/login", &ip, body.clone()))
            .await
            .unwrap();
        assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);

        let second = hardened
            .oneshot(post_json("/login", &ip, body))
            .await
            .unwrap();
        assert_eq!(
            second.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the hardened builder must see the budget the bare builder spent"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_router_logout_revokes_the_session() {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let state = create_test_state_with_pool(pool.clone());
        let email = format!("bare_logout_{}@example.com", uuid::Uuid::new_v4());
        state
            .service
            .signup(
                &email,
                &format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            )
            .await
            .expect("signup");
        let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("user row");
        let sessions = SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        );
        let (_session, raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("session");
        let token_hash = SessionService::hash_raw_id(&raw_id);

        let app = routes(state.service, test_config_with_totp_key()).expect("bare routes");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, format!("sid={raw_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                .bind(&token_hash)
                .fetch_one(&pool)
                .await
                .expect("count sessions");
        assert_eq!(
            remaining, 0,
            "bare-router logout must delete the session row"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_op_rejects_ambiguous_session_cookie() {
        let state = create_test_state();
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "sid=one".parse().unwrap());
        headers.append(header::COOKIE, "sid=two".parse().unwrap());
        let ctx = RequestContext::new(headers, None);

        let error = logout_op(&state, &ctx, None)
            .await
            .expect_err("an ambiguous session cookie must not be treated as absent");
        assert!(matches!(error.error, AppError::SessionInvalid));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_op_with_ambiguous_cookie_and_bearer_attempts_revocation() {
        // Unreachable store: reaching revocation must surface a store error,
        // never the cookie rejection that would skip it.
        let state =
            create_test_state_with_url(Some("postgres://postgres:postgres@127.0.0.1:1/postgres"));
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "sid=one".parse().unwrap());
        headers.append(header::COOKIE, "sid=two".parse().unwrap());
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer test-token"),
        );
        let ctx = RequestContext::new(headers, None);

        let error = logout_op(&state, &ctx, None)
            .await
            .expect_err("an unreachable store must surface as an error");
        assert!(
            !matches!(error.error, AppError::SessionInvalid),
            "the bearer must reach revocation even when the cookie is ambiguous"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_op_rejects_over_cap_presented_session_values_before_store_work() {
        let state =
            create_test_state_with_url(Some("postgres://postgres:postgres@127.0.0.1:1/postgres"));
        let cookies = (0..MAX_LOGOUT_SESSION_VALUES)
            .map(|i| format!("sid=session-{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookies.parse().unwrap());
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer extra-bearer"),
        );
        let ctx = RequestContext::new(headers, None);

        let error = logout_op(&state, &ctx, None)
            .await
            .expect_err("over-cap logout must be rejected");
        assert!(
            matches!(error.error, AppError::SessionInvalid),
            "over-cap request must fail before touching the unreachable store"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_op_rejects_over_cap_cookie_values_with_matching_bearer_before_store_work() {
        let state =
            create_test_state_with_url(Some("postgres://postgres:postgres@127.0.0.1:1/postgres"));
        let cookies = (0..=MAX_LOGOUT_SESSION_VALUES)
            .map(|i| format!("sid=session-{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookies.parse().unwrap());
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer session-0"),
        );
        let ctx = RequestContext::new(headers, None);

        let error = logout_op(&state, &ctx, None)
            .await
            .expect_err("over-cap cookie values must be rejected even with a matching bearer");
        assert!(
            matches!(error.error, AppError::SessionInvalid),
            "collector cap must fail before touching the unreachable store"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn logout_op_accepts_cap_presented_session_values() {
        let state =
            create_test_state_with_url(Some("postgres://postgres:postgres@127.0.0.1:1/postgres"));
        let cookies = (0..MAX_LOGOUT_SESSION_VALUES - 1)
            .map(|i| format!("sid=session-{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookies.parse().unwrap());
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer test-token"),
        );
        let ctx = RequestContext::new(headers, None);

        let error = logout_op(&state, &ctx, None)
            .await
            .expect_err("unreachable store must surface as an error");
        assert!(
            !matches!(error.error, AppError::SessionInvalid),
            "a request at the cap must reach revocation"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_router_logout_rejects_ambiguous_session_cookie_without_revoking() {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let state = create_test_state_with_pool(pool.clone());
        let email = format!("ambiguous_logout_{}@example.com", uuid::Uuid::new_v4());
        state
            .service
            .signup(
                &email,
                &format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            )
            .await
            .expect("signup");
        let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("user row");
        let sessions = SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        );
        let (_session, raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("session");
        let token_hash = SessionService::hash_raw_id(&raw_id);

        let app = routes(state.service, test_config_with_totp_key()).expect("bare routes");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, format!("sid={raw_id}; sid=conflicting"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "an ambiguous session cookie must never claim a successful logout"
        );

        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                .bind(&token_hash)
                .fetch_one(&pool)
                .await
                .expect("count sessions");
        assert_eq!(
            remaining, 1,
            "no value can be safely chosen for revocation, so the session must survive"
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_router_logout_with_ambiguous_cookie_revokes_all_presented_sessions() {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool.clone());
        state.config = Some(Arc::new(Config::default()));
        let email = format!(
            "ambiguous_bearer_logout_{}@example.com",
            uuid::Uuid::new_v4()
        );
        state
            .service
            .signup(
                &email,
                &format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            )
            .await
            .expect("signup");
        let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("user row");
        let sessions = SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        );
        // Three real sessions with distinct raw ids, so no presented
        // session can coincidentally stand in for another.
        let (_cookie_session, cookie_raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("cookie session");
        let (_cookie_session_2, cookie_raw_id_2) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("second cookie session");
        let (_bearer_session, bearer_raw_id) = sessions
            .create_session(user_id, "bearer", None, None)
            .await
            .expect("bearer session");
        let cookie_token_hash = SessionService::hash_raw_id(&cookie_raw_id);
        let cookie_token_hash_2 = SessionService::hash_raw_id(&cookie_raw_id_2);
        let bearer_token_hash = SessionService::hash_raw_id(&bearer_raw_id);

        let app = routes(state.service, test_config_with_totp_key()).expect("bare routes");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(
                header::COOKIE,
                format!("sid={cookie_raw_id}; sid={cookie_raw_id_2}"),
            )
            .header(header::AUTHORIZATION, format!("Bearer {bearer_raw_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NO_CONTENT,
            "an identifiable bearer must not be suppressed by an ambiguous cookie"
        );
        assert!(
            resp.headers().contains_key(header::SET_COOKIE),
            "a logout that revokes an identified session must clear cookies"
        );

        let bearer_remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                .bind(&bearer_token_hash)
                .fetch_one(&pool)
                .await
                .expect("count bearer sessions");
        assert_eq!(
            bearer_remaining, 0,
            "the bearer session is identifiable and must be revoked"
        );
        for token_hash in [&cookie_token_hash, &cookie_token_hash_2] {
            let remaining: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                    .bind(token_hash.as_str())
                    .fetch_one(&pool)
                    .await
                    .expect("count cookie sessions");
            assert_eq!(
                remaining, 0,
                "every presented cookie session must be revoked"
            );
        }

        // Same presentation split across separate Cookie header fields.
        let (_cookie_session_3, cookie_raw_id_3) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("third cookie session");
        let (_cookie_session_4, cookie_raw_id_4) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("fourth cookie session");
        let (_bearer_session_2, bearer_raw_id_2) = sessions
            .create_session(user_id, "bearer", None, None)
            .await
            .expect("second bearer session");
        let presented_hashes = [
            SessionService::hash_raw_id(&cookie_raw_id_3),
            SessionService::hash_raw_id(&cookie_raw_id_4),
            SessionService::hash_raw_id(&bearer_raw_id_2),
        ];

        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, format!("sid={cookie_raw_id_3}"))
            .header(header::COOKIE, format!("sid={cookie_raw_id_4}"))
            .header(header::AUTHORIZATION, format!("Bearer {bearer_raw_id_2}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(resp.headers().contains_key(header::SET_COOKIE));

        for token_hash in &presented_hashes {
            let remaining: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                    .bind(token_hash.as_str())
                    .fetch_one(&pool)
                    .await
                    .expect("count presented sessions");
            assert_eq!(remaining, 0, "every presented session must be revoked");
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn bare_router_logout_with_unique_cookie_and_bearer_revokes_presented() {
        use tower::ServiceExt;
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };
        let mut state = create_test_state_with_pool(pool.clone());
        state.config = Some(Arc::new(Config::default()));
        let email = format!("unique_bearer_logout_{}@example.com", uuid::Uuid::new_v4());
        state
            .service
            .signup(
                &email,
                &format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            )
            .await
            .expect("signup");
        let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("user row");
        let sessions = SessionService::new(
            Arc::clone(state.service.store()),
            Arc::new(Config::default()),
        );
        let app = routes(state.service, test_config_with_totp_key()).expect("bare routes");

        // Distinct cookie and bearer sessions are both revoked.
        let (_cookie_session, cookie_raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("cookie session");
        let (_bearer_session, bearer_raw_id) = sessions
            .create_session(user_id, "bearer", None, None)
            .await
            .expect("bearer session");

        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, format!("sid={cookie_raw_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {bearer_raw_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        for raw_id in [&cookie_raw_id, &bearer_raw_id] {
            let remaining: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                    .bind(SessionService::hash_raw_id(raw_id))
                    .fetch_one(&pool)
                    .await
                    .expect("count sessions");
            assert_eq!(remaining, 0, "every presented session must be revoked");
        }

        // The same session presented in both forms is revoked.
        let (_session, raw_id) = sessions
            .create_session(user_id, "cookie", None, None)
            .await
            .expect("session");
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, format!("sid={raw_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {raw_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                .bind(SessionService::hash_raw_id(&raw_id))
                .fetch_one(&pool)
                .await
                .expect("count sessions");
        assert_eq!(remaining, 0, "the presented session must be revoked");

        // Dead presented values still answer 204.
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/logout")
            .header(header::COOKIE, "sid=dead-cookie-value")
            .header(header::AUTHORIZATION, "Bearer dead-bearer-value")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    /// A state built for handler tests must not run the production outbox worker: that worker
    /// rewrites `email_outbox` on startup and on every poll tick, off-lock, so it can reset or
    /// delete a row the owning test is asserting on.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_state_runs_no_outbox_worker() {
        let _guard = crate::db::DB_TEST_LOCK.lock().await;
        let Some(pool) = db_test_pool().await else {
            return;
        };

        let stale_id = uuid::Uuid::new_v4();
        let expired_id = uuid::Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at)
            VALUES ($1, $2, 'verification', '{}'::jsonb, $3, 0, NOW() - INTERVAL '10 seconds')
            "#,
        )
        .bind(stale_id)
        .bind(format!("handler_stale_{stale_id}@example.com"))
        .bind(crate::db::models::OUTBOX_STATUS_PROCESSING)
        .execute(&pool)
        .await
        .expect("insert expired processing row");
        sqlx::query(
            r#"
            INSERT INTO email_outbox (id, recipient, email_type, payload, status, retry_count, next_retry_at, sent_at)
            VALUES ($1, $2, 'verification', '{}'::jsonb, $3, 0, NOW(), NOW() - INTERVAL '10 days')
            "#,
        )
        .bind(expired_id)
        .bind(format!("handler_expired_{expired_id}@example.com"))
        .bind(crate::db::models::OUTBOX_STATUS_SENT)
        .execute(&pool)
        .await
        .expect("insert retainable sent row");

        let _state = create_test_state();

        // The worker recovers stale leases and purges expired `sent` rows immediately on
        // spawn, so two poll intervals leave no room for a lucky-timing pass.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

        let stale = crate::db::outbox::get_outbox_by_id(&pool, stale_id)
            .await
            .expect("fetch expired processing row")
            .expect("row exists");
        assert_eq!(
            stale.status,
            crate::db::models::OUTBOX_STATUS_PROCESSING,
            "building a handler test state must not run recover_stale_processing"
        );
        assert!(
            crate::db::outbox::get_outbox_by_id(&pool, expired_id)
                .await
                .expect("fetch sent row")
                .is_some(),
            "building a handler test state must not run cleanup_sent_outbox"
        );

        let _ = sqlx::query("DELETE FROM email_outbox WHERE id IN ($1, $2)")
            .bind(stale_id)
            .bind(expired_id)
            .execute(&pool)
            .await;
    }

    #[cfg(feature = "postgres")]
    fn login_rejection_router() -> Router {
        Router::new()
            .route(
                "/login",
                axum::routing::post(login).layer(axum::extract::DefaultBodyLimit::max(64)),
            )
            .with_state(create_test_state())
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn oversized_login_body_returns_413() {
        use tower::ServiceExt;

        let oversized = format!("{{\"email\":\"{}\",\"password\":\"x\"}}", "a".repeat(200));
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/login")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(oversized))
            .unwrap();

        let resp = login_rejection_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert_eq!(err.message, "Request body too large");
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn numeric_login_body_returns_400_without_logging_value() {
        use std::sync::{Arc, Mutex};

        use tower::ServiceExt;

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let make_subscriber = {
            let sink = sink.clone();
            move || {
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_max_level(tracing::Level::DEBUG)
                    .with_writer({
                        let sink = sink.clone();
                        move || sink.clone()
                    })
                    .finish()
            }
        };
        // A global default must exist before callsite interest is rebuilt, or
        // callsites cache as disabled process-wide; the thread-local guard below
        // is what captures this test's events.
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(std::io::sink)
                .finish(),
        );

        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/login")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                "{\"email\":123456,\"password\":123456}",
            ))
            .unwrap();

        let _guard = tracing::subscriber::set_default(make_subscriber());
        tracing::callsite::rebuild_interest_cache();

        let resp = login_rejection_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert_eq!(err.message, "Invalid request body");

        let logged = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            logged.contains("JsonDataError"),
            "missing class label: {logged}"
        );
        assert!(
            !logged.contains("123456"),
            "submitted value leaked: {logged}"
        );
    }
}

#[cfg(all(test, feature = "postgres"))]
mod core_tests {
    use http::HeaderMap;

    use super::*;

    fn state_with_ip_limiter(max_attempts: u32) -> AuthHandlerState {
        let mut state = create_test_state();
        let limiter = Arc::new(
            RateLimiter::with_config(
                RateLimitConfig {
                    enabled: true,
                    max_attempts,
                    window_secs: 60,
                    login_cooldown_secs: 300,
                },
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );
        state.rate_limiter = Some(limiter);
        state
    }

    async fn state_with_exhausted_ip_limiter() -> AuthHandlerState {
        let state = state_with_ip_limiter(1);
        state
            .rate_limiter
            .as_ref()
            .expect("limiter")
            .check_ip("127.0.0.1")
            .await
            .expect("first attempt admitted");
        state
    }

    fn assert_rate_limited_with_retry_after(error: OpError) {
        assert_eq!(error.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(matches!(
            &error.error,
            AppError::RateLimitExceededWithRetry(_)
        ));
        let reply = error.error.into_http_reply();
        assert!(
            reply
                .headers
                .iter()
                .any(|(name, _)| *name == header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn login_op_validates_before_limiter() {
        let state = state_with_exhausted_ip_limiter().await;
        let ctx = RequestContext::new(HeaderMap::new(), None);

        let error = login_op(
            &state,
            &ctx,
            LoginRequest {
                email: String::new(),
                password: String::new(),
            },
        )
        .await
        .unwrap_err();

        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert!(matches!(error.error, AppError::InvalidCredentials));
    }

    #[tokio::test]
    async fn signup_op_validates_before_limiter() {
        let state = state_with_exhausted_ip_limiter().await;
        let ctx = RequestContext::new(HeaderMap::new(), None);

        let error = signup_op(
            &state,
            &ctx,
            SignupRequest {
                email: "valid@example.com".to_string(),
                password: format!("s_{}", uuid::Uuid::new_v4().simple())[..5].to_string(),
            },
        )
        .await
        .unwrap_err();

        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn verify_email_op_checks_limiter_before_validation() {
        let state = state_with_exhausted_ip_limiter().await;
        let ctx = RequestContext::new(HeaderMap::new(), None);

        let error = verify_email_op(
            &state,
            &ctx,
            VerifyEmailRequest {
                token: "not-a-valid-hex-token".to_string(),
            },
        )
        .await
        .unwrap_err();

        assert_rate_limited_with_retry_after(error);
    }

    #[tokio::test]
    async fn verify_email_op_charges_limiter_once_and_rejects_invalid_token() {
        let state = state_with_ip_limiter(2);
        let ctx = RequestContext::new(HeaderMap::new(), None);
        let invalid = || VerifyEmailRequest {
            token: "not-a-valid-hex-token".to_string(),
        };

        for attempt in 1..=2 {
            let error = verify_email_op(&state, &ctx, invalid()).await.unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "attempt {attempt}");
            assert!(matches!(&error.error, AppError::InvalidToken));
        }

        let error = verify_email_op(&state, &ctx, invalid()).await.unwrap_err();
        assert_rate_limited_with_retry_after(error);
    }

    #[tokio::test]
    async fn reset_password_op_checks_limiter_before_validation() {
        let state = state_with_exhausted_ip_limiter().await;
        let ctx = RequestContext::new(HeaderMap::new(), None);

        let error = reset_password_op(
            &state,
            &ctx,
            PasswordResetConfirmRequest {
                token: "short-token".to_string(),
                new_password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
            },
        )
        .await
        .unwrap_err();

        assert_rate_limited_with_retry_after(error);
    }

    #[tokio::test]
    async fn reset_password_op_charges_limiter_once_and_rejects_invalid_token() {
        let state = state_with_ip_limiter(2);
        let ctx = RequestContext::new(HeaderMap::new(), None);
        let invalid = || PasswordResetConfirmRequest {
            token: "short-token".to_string(),
            new_password: format!("ValidPass_{}!", uuid::Uuid::new_v4().simple()),
        };

        for attempt in 1..=2 {
            let error = reset_password_op(&state, &ctx, invalid())
                .await
                .unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "attempt {attempt}");
            assert!(matches!(&error.error, AppError::InvalidToken));
        }

        let error = reset_password_op(&state, &ctx, invalid())
            .await
            .unwrap_err();
        assert_rate_limited_with_retry_after(error);
    }
}
