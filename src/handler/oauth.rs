#[cfg(all(test, feature = "postgres"))]
use std::sync::Arc;

use axum::{
    Form, Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    adapter::axum::{
        middleware::{csrf_middleware, require_auth},
        router::PeerAddr,
    },
    auth::models::LoginResponse,
    config::TOTP_CHALLENGE_COOKIE,
    db::models::{OAuthAccount, Session},
    error::{AppError, truncate_for_log},
    handler::{
        HttpReply, RequestContext,
        auth::{json_rejection_response, service_error_response},
        client_ip, op_response, resolve_client_ip,
        totp::{
            FreshProofRequest, VerifiedProof, charge_totp_proof_budgets,
            ensure_password_proof_current, totp_budget_exceeded_error, verify_fresh_proof,
        },
    },
    middleware::AuthUser,
    oauth::{OAUTH_BODY_LIMIT, OAuthCallbackOutcome, SUPPORTED_PROVIDERS},
    ratelimit::rate_limit_key,
    session::cookie::{read_session_cookie, set_csrf_cookie, set_session_cookie},
    state::AppState,
};

/// Upper bound on `redirect_url`; the value is signed into the state cookie and
/// re-emitted as `Location`, so an unbounded value blows past header limits.
const MAX_REDIRECT_URL_LEN: usize = 2048;

#[derive(Debug, Deserialize)]
pub struct InitiateQuery {
    pub redirect_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    #[serde(rename = "type")]
    pub session_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AppleCallbackForm {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub user: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LinkRequest {
    pub code: String,
    pub state: String,
}

#[derive(Debug, Serialize)]
pub struct OAuthSuccessResponse {
    pub user_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OAuthInitiateResponse {
    pub authorize_url: String,
}

#[derive(Debug, Serialize)]
pub struct MessageResponse {
    pub message: &'static str,
}

/// Sanitizes redirect targets to prevent open redirect vulnerabilities (CWE-601).
///
/// Rejects scheme-relative URLs ("//"), backslashes ("/\"), whitespace, and control chars.
#[must_use]
pub fn safe_oauth_redirect(target: &str) -> &str {
    if target.is_empty() || !target.starts_with('/') {
        return "/";
    }
    if target.len() > 1 && (target.as_bytes()[1] == b'/' || target.as_bytes()[1] == b'\\') {
        return "/";
    }
    if target
        .chars()
        .any(|c| c == '\\' || c == ' ' || c.is_control())
    {
        return "/";
    }
    target
}

/// Attaches a `Set-Cookie` header clearing the provider-scoped OAuth state cookie.
fn oauth_error_response(state: &AppState, provider: &str, err: AppError) -> Response {
    let mut resp = err.into_response();
    clear_state_cookie(&mut resp, state, provider);
    resp
}

/// Appends a `Set-Cookie` header, logging when the value cannot be encoded.
///
/// Cookie strings are usually built from config values vetted by
/// `OAuthConfig::validate`, but that guarantee is bypassable, so a
/// `HeaderValue::from_str` rejection drops the header and emits an error log
/// (cookie name only, never the value) instead of failing silently. Callers
/// keep their status/`Location` semantics; the missing `Set-Cookie` is now
/// traceable. Valid input takes the identical append path as before.
fn append_set_cookie(resp: &mut Response, cookie: &str) {
    match header::HeaderValue::from_str(cookie) {
        Ok(hv) => {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
        Err(_) => {
            let name = cookie.split(['=', ';']).next().unwrap_or("");
            tracing::error!(
                event = "cookie_build_failed",
                kind = "oauth_state",
                cookie = %truncate_for_log(name),
                "oauth state cookie attach failed",
            );
        }
    }
}

fn clear_state_cookie(resp: &mut Response, state: &AppState, provider: &str) {
    append_set_cookie(
        resp,
        &state
            .oauth_service
            .clear_state_cookie_for_provider(provider),
    );
}

/// Builds the HttpOnly cookie that hands a pending 2FA challenge to the app on the
/// browser path. Script-unreadable and expiring with the challenge.
fn build_totp_challenge_cookie(
    session: &crate::config::SessionConfig,
    challenge_token: &str,
    ttl_secs: u64,
) -> Result<header::HeaderValue, AppError> {
    let mut parts = vec![
        format!("{TOTP_CHALLENGE_COOKIE}={challenge_token}"),
        format!("Max-Age={ttl_secs}"),
        // The destination is arbitrary, so the session's `cookie_path` could hide this
        // from it. Root scope keeps the short-lived, HttpOnly token reachable there.
        "Path=/".to_string(),
        format!("SameSite={}", session.cookie_same_site),
        "HttpOnly".to_string(),
    ];
    if session.cookie_secure {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = &session.cookie_domain {
        parts.push(format!("Domain={domain}"));
    }
    header::HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "totp_challenge");
        AppError::Internal
    })
}

fn check_redirect_url(redirect_url: Option<String>) -> Result<Option<String>, AppError> {
    match redirect_url {
        Some(url) if url.len() > MAX_REDIRECT_URL_LEN => Err(AppError::ValidationError(format!(
            "redirect_url exceeds {MAX_REDIRECT_URL_LEN} bytes"
        ))),
        other => Ok(other),
    }
}

fn oauth_rate_limit_key(ip: &str, provider: &str, op: &str) -> String {
    rate_limit_key(&format!("oauth:{op}:{provider}"), ip)
}

async fn check_oauth_rate_limit(
    state: &AppState,
    ip: &str,
    provider: &str,
    op: &str,
) -> Result<(), AppError> {
    if !state.config.rate_limit.enabled {
        return Ok(());
    }
    let key = oauth_rate_limit_key(ip, provider, op);
    state.rate_limiter.check_rate_limit(&key).await
}

async fn enforce_oauth_rate_limit(
    state: &AppState,
    ip: &str,
    provider: &str,
    op: &str,
) -> Option<Response> {
    if let Err(err) = check_oauth_rate_limit(state, ip, provider, op).await {
        let key = oauth_rate_limit_key(ip, provider, op);
        let mut resp = oauth_error_response(state, provider, err);
        match state.rate_limiter.remaining_cooldown(&key).await {
            Ok(Some(secs)) => {
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from(secs));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(event = "rate_limiter_remaining_cooldown_failed", error = %e);
            }
        }
        return Some(resp);
    }
    None
}

fn wants_oauth_bearer(headers: &HeaderMap, query_type: Option<&str>) -> bool {
    if let Some(h) = headers.get("x-auth-type")
        && let Ok(s) = h.to_str()
        && s.eq_ignore_ascii_case("bearer")
    {
        return true;
    }
    if let Some(t) = query_type
        && t.eq_ignore_ascii_case("bearer")
    {
        return true;
    }
    false
}

fn wants_oauth_json(headers: &HeaderMap, query_type: Option<&str>) -> bool {
    if wants_oauth_bearer(headers, query_type) {
        return true;
    }
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|accept| {
            accept.split(',').any(|media_range| {
                media_range.split(';').next().is_some_and(|media_type| {
                    media_type.trim().eq_ignore_ascii_case("application/json")
                })
            })
        })
}

/// Shared tail for both initiation handlers: JSON clients get the authorize
/// URL in the body, navigations get the 302. Callable only after the service
/// has minted state, so the cookie is identical on both arms.
fn initiate_response(headers: &HeaderMap, auth_url: String, set_cookie_str: &str) -> Response {
    let mut resp = if wants_oauth_json(headers, None) {
        (
            StatusCode::OK,
            Json(OAuthInitiateResponse {
                authorize_url: auth_url,
            }),
        )
            .into_response()
    } else {
        (StatusCode::FOUND, [(header::LOCATION, auth_url)]).into_response()
    };
    append_set_cookie(&mut resp, set_cookie_str);
    resp
}

/// POST /auth/oauth/{provider} (and /api/auth/oauth/{provider})
///
/// Initiates the OAuth authorization flow, generating a signed state cookie and
/// returning a 302 redirect (or the authorize URL as JSON for API clients). Sits behind
/// `csrf_middleware`: a request carrying a session cookie must present the CSRF pair.
pub async fn oauth_initiate_op(
    state: &AppState,
    provider: &str,
    ctx: &RequestContext,
    query: InitiateQuery,
) -> Result<HttpReply, AppError> {
    let response = oauth_initiate_inner(state, provider, &ctx.headers, ctx.peer, query).await;
    response_to_http_reply(response).await
}

pub async fn oauth_initiate(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    Query(query): Query<InitiateQuery>,
) -> Response {
    oauth_initiate_inner(&state, &provider, &headers, peer.0, query).await
}

async fn oauth_initiate_inner(
    state: &AppState,
    provider: &str,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    query: InitiateQuery,
) -> Response {
    let rate_ip = client_ip(headers, peer, state.config.trust_proxy_hops);
    if !SUPPORTED_PROVIDERS.contains(&provider) {
        return oauth_error_response(state, provider, AppError::OAuthProviderNotFound);
    }

    if let Some(resp) = enforce_oauth_rate_limit(state, &rate_ip, provider, "initiate").await {
        return resp;
    }

    let redirect_url = match check_redirect_url(query.redirect_url) {
        Ok(url) => url,
        Err(e) => return oauth_error_response(state, provider, e),
    };

    let (auth_url, set_cookie_str) = match state.oauth_service.initiate_flow(provider, redirect_url)
    {
        Ok(v) => v,
        Err(e) => return oauth_error_response(state, provider, e),
    };

    initiate_response(headers, auth_url, &set_cookie_str)
}

/// POST /auth/oauth/{provider}/link/initiate (and /api/auth/oauth/{provider}/link/initiate)
///
/// Initiates an authenticated account linking flow, embedding user_id in the signed state.
/// Requires an authenticated session and the session-bound CSRF pair
/// (`csrf_middleware`), like login initiation.
pub async fn oauth_link_initiate(
    State(state): State<AppState>,
    AuthUser {
        user_id,
        session_hash,
        ..
    }: AuthUser,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    Query(query): Query<InitiateQuery>,
) -> Response {
    let rate_ip = client_ip(&headers, peer.0, state.config.trust_proxy_hops);
    if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
        return oauth_error_response(&state, &provider, AppError::OAuthProviderNotFound);
    }

    if let Some(resp) = enforce_oauth_rate_limit(&state, &rate_ip, &provider, "initiate").await {
        return resp;
    }

    let redirect_url = match check_redirect_url(query.redirect_url) {
        Ok(url) => url,
        Err(e) => return oauth_error_response(&state, &provider, e),
    };

    let (auth_url, set_cookie_str) = match state.oauth_service.initiate_link_flow(
        &provider,
        user_id,
        redirect_url,
        Some(session_hash),
    ) {
        Ok(v) => v,
        Err(e) => return oauth_error_response(&state, &provider, e),
    };

    initiate_response(&headers, auth_url, &set_cookie_str)
}

/// GET /auth/oauth/{provider}/callback (and /api/auth/oauth/{provider}/callback)
///
/// For a login that completes in the callback (no second factor), refuses
/// (403) a login that would replace a different user's live session, leaving
/// that session untouched, and fails closed when the presented session cannot
/// be looked up. Same-user, absent, and expired sessions proceed unchanged.
/// A login that requires TOTP returns a challenge first; this guard does not
/// run on redemption.
pub async fn oauth_callback(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let params = CallbackParams {
        provider: &provider,
        code: query.code.as_deref(),
        state: query.state.as_deref(),
        error: query.error.as_deref(),
        session_type: query.session_type.as_deref(),
    };
    handle_callback_internal(&state, &headers, peer.0, params).await
}

/// POST /auth/oauth/{provider}/callback (and /api/auth/oauth/{provider}/callback)
///
/// Handles Apple `form_post` responses. Callbacks live in
/// `public_oauth_callback_routes`, which is deliberately CSRF-exempt (unlike
/// `public_oauth_routes`, the initiation router that `csrf_middleware` wraps):
/// the signed `state` parameter supplies the cross-site request binding instead.
pub async fn oauth_callback_post(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    Form(form): Form<AppleCallbackForm>,
) -> Response {
    let params = CallbackParams {
        provider: &provider,
        code: form.code.as_deref(),
        state: form.state.as_deref(),
        error: form.error.as_deref(),
        session_type: None,
    };
    handle_callback_internal(&state, &headers, peer.0, params).await
}

struct CallbackParams<'a> {
    provider: &'a str,
    code: Option<&'a str>,
    state: Option<&'a str>,
    error: Option<&'a str>,
    session_type: Option<&'a str>,
}

fn log_callback_failure(
    provider: &str,
    reason: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
    error: Option<&str>,
) {
    tracing::info!(
        event = "oauth_callback_failure",
        provider = provider,
        reason = reason,
        error = error.map(truncate_for_log),
        ip = ?ip,
        user_agent = user_agent.map(truncate_for_log),
    );
}

/// True when a callback presents a live session belonging to a different user.
///
/// Swapping a live session for another user's is login CSRF. Only a resolved
/// session can conflict: an absent, expired, or invalid cookie carries no live
/// authority, so the normal login path must proceed unchanged.
fn callback_session_conflict(presented: Option<&Session>, resolved_user_id: Uuid) -> bool {
    presented.is_some_and(|session| session.user_id != resolved_user_id)
}

/// Classify a presented-session lookup for the callback conflict guard.
///
/// Only an explicit not-found or expired result means the cookie carries no
/// live authority. Every other error surfaces so the caller fails closed
/// instead of treating an uninspectable session as absent.
fn classify_presented_session(
    lookup: Result<Session, AppError>,
) -> Result<Option<Session>, AppError> {
    match lookup {
        Ok(session) => Ok(Some(session)),
        Err(AppError::SessionNotFound | AppError::SessionExpired) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Resolve the session cookie presented to a callback, if it carries live authority.
async fn resolve_presented_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<Session>, AppError> {
    let Some(raw) = read_session_cookie(headers, &state.config.session.cookie_name) else {
        return Ok(None);
    };
    classify_presented_session(state.session_service.get_session(&raw).await)
}

/// Best-effort discard of a session minted for a callback that is being rejected.
///
/// The raw token never reaches the client, so a surviving row is unusable, but
/// one retry covers a transient store error before the final failure is logged.
async fn discard_minted_session(state: &AppState, raw_token: &str) {
    let mut last_error = None;
    for _ in 0..2 {
        match state.session_service.invalidate_session(raw_token).await {
            Ok(()) => return,
            Err(error) => last_error = Some(error),
        }
    }
    if let Some(error) = last_error {
        tracing::error!(
            event = "oauth_callback_session_cleanup_failed",
            error = %error,
        );
    }
}

async fn handle_callback_internal(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    params: CallbackParams<'_>,
) -> Response {
    let provider = params.provider;
    if !SUPPORTED_PROVIDERS.contains(&provider) {
        return oauth_error_response(state, provider, AppError::OAuthProviderNotFound);
    }

    let rate_ip = client_ip(headers, peer, state.config.trust_proxy_hops);
    let logged_ip =
        resolve_client_ip(headers, peer, state.config.trust_proxy_hops).map(|ip| ip.to_string());
    let logged_ip = logged_ip.as_deref();

    if let Some(resp) = enforce_oauth_rate_limit(state, &rate_ip, provider, "callback").await {
        return resp;
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());

    if let Some(err) = params.error {
        log_callback_failure(provider, "provider_error", logged_ip, user_agent, Some(err));
        return oauth_error_response(state, provider, AppError::OAuthProviderError);
    }

    let Some(code) = params.code.filter(|c| !c.trim().is_empty()) else {
        log_callback_failure(provider, "code_invalid", logged_ip, user_agent, None);
        return oauth_error_response(state, provider, AppError::OAuthCodeInvalid);
    };

    let Some(state_param) = params.state.filter(|s| !s.trim().is_empty()) else {
        log_callback_failure(provider, "state_invalid", logged_ip, user_agent, None);
        return oauth_error_response(state, provider, AppError::OAuthStateInvalid);
    };

    let wants_bearer = wants_oauth_bearer(headers, params.session_type);
    let wants_json = wants_oauth_json(headers, params.session_type);
    let session_type = if wants_bearer { "bearer" } else { "cookie" };

    let cookie_header = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());

    let result = match state
        .oauth_service
        .handle_callback_extended(
            provider,
            code,
            state_param,
            cookie_header,
            session_type,
            logged_ip,
            user_agent,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return oauth_error_response(state, provider, e),
    };

    match result {
        OAuthCallbackOutcome::Login(result) => {
            if wants_bearer {
                let mut resp = (
                    StatusCode::OK,
                    Json(OAuthSuccessResponse {
                        user_id: result.user.id,
                        token: Some(result.raw_token),
                        csrf_token: None,
                        expires_at: result.session.absolute_expires_at,
                        redirect_url: None,
                    }),
                )
                    .into_response();
                append_set_cookie(&mut resp, &result.clear_cookie_header);
                return resp;
            }

            // Never overwrite a different user's live session with the OAuth user's:
            // that is login CSRF. Only a resolvable session for another user conflicts;
            // an absent or expired cookie carries no live authority.
            // Residual (accepted): Apple's cross-site `form_post` POST does not carry
            // the `SameSite=Lax` session cookie, so a victim with a live session looks
            // cookie-less here and the guard cannot see what it protects. Closing that
            // needs an anonymous intent token bound to the callback, which is out of
            // scope; the signed state still binds the request to the initiating browser.
            let presented_session = match resolve_presented_session(state, headers).await {
                Ok(session) => session,
                Err(error) => {
                    // A failed lookup is not evidence of no authority: reject rather
                    // than overwrite a session that could not be inspected.
                    tracing::error!(
                        event = "oauth_callback_session_lookup_failed",
                        error = %error,
                    );
                    discard_minted_session(state, &result.raw_token).await;
                    return oauth_error_response(state, provider, AppError::Internal);
                }
            };
            if callback_session_conflict(presented_session.as_ref(), result.user.id) {
                // The service mints the session before this handler can see the
                // conflict; drop it so the rejected callback leaves nothing usable.
                // The victim's presented session is never touched.
                discard_minted_session(state, &result.raw_token).await;
                tracing::warn!(
                    event = "oauth_callback_session_conflict",
                    provider = provider,
                );
                return oauth_error_response(state, provider, AppError::OAuthStateInvalid);
            }

            let sanitized_redirect = safe_oauth_redirect(&result.redirect_url);

            let mut resp = if wants_json {
                (
                    StatusCode::OK,
                    Json(OAuthSuccessResponse {
                        user_id: result.user.id,
                        token: None,
                        csrf_token: result.session.csrf_token.clone(),
                        expires_at: result.session.absolute_expires_at,
                        redirect_url: Some(sanitized_redirect.to_string()),
                    }),
                )
                    .into_response()
            } else {
                (StatusCode::FOUND, [(header::LOCATION, sanitized_redirect)]).into_response()
            };

            match set_session_cookie(&state.config, &result.raw_token) {
                Ok(hv) => {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                Err(e) => return oauth_error_response(state, provider, e),
            }

            if let Some(ref csrf) = result.session.csrf_token {
                match set_csrf_cookie(&state.config, csrf) {
                    Ok(hv) => {
                        resp.headers_mut().append(header::SET_COOKIE, hv);
                    }
                    Err(e) => return oauth_error_response(state, provider, e),
                }
            }

            append_set_cookie(&mut resp, &result.clear_cookie_header);
            resp
        }
        OAuthCallbackOutcome::TwoFactorRequired {
            challenge_token,
            redirect_url,
            clear_cookie_header,
        } => {
            // A browser cannot read a JSON body on a navigation, so it gets the
            // challenge in an HttpOnly cookie and a redirect back to the destination.
            // API clients keep the body handoff. The token never enters a URL.
            let mut resp = if wants_json {
                (
                    StatusCode::OK,
                    Json(LoginResponse::two_factor_required(challenge_token)),
                )
                    .into_response()
            } else {
                let cookie = match build_totp_challenge_cookie(
                    &state.config.session,
                    &challenge_token,
                    state.config.totp.challenge_token_ttl_secs,
                ) {
                    Ok(cookie) => cookie,
                    Err(error) => return oauth_error_response(state, provider, error),
                };
                let mut resp = (
                    StatusCode::FOUND,
                    [(header::LOCATION, safe_oauth_redirect(&redirect_url))],
                )
                    .into_response();
                resp.headers_mut().append(header::SET_COOKIE, cookie);
                resp
            };
            append_set_cookie(&mut resp, &clear_cookie_header);
            resp
        }
        OAuthCallbackOutcome::Linked {
            user: _,
            account,
            redirect_url,
            clear_cookie_header,
        } => {
            let mut resp = if wants_json {
                (StatusCode::OK, Json(account)).into_response()
            } else {
                let sanitized_redirect = safe_oauth_redirect(&redirect_url);
                (StatusCode::FOUND, [(header::LOCATION, sanitized_redirect)]).into_response()
            };

            append_set_cookie(&mut resp, &clear_cookie_header);
            resp
        }
    }
}

/// GET /auth/oauth/accounts (and /api/auth/oauth/accounts)
///
/// Lists all external identities linked to the authenticated user.
pub async fn list_accounts_op(state: &AppState, user_id: Uuid) -> Result<HttpReply, AppError> {
    let accounts = state.oauth_service.list_linked_accounts(user_id).await?;
    HttpReply::json(StatusCode::OK, &accounts)
}

pub async fn list_accounts(
    State(state): State<AppState>,
    AuthUser { user_id, .. }: AuthUser,
) -> Result<Json<Vec<OAuthAccount>>, AppError> {
    let accounts = state.oauth_service.list_linked_accounts(user_id).await?;
    Ok(Json(accounts))
}

pub async fn oauth_link_initiate_op(
    state: &AppState,
    auth_user: AuthUser,
    provider: String,
    ctx: &RequestContext,
    query: InitiateQuery,
) -> Result<HttpReply, AppError> {
    let resp = oauth_link_initiate(
        State(state.clone()),
        auth_user,
        Path(provider),
        ctx.headers.clone(),
        PeerAddr(ctx.peer),
        Query(query),
    )
    .await;
    response_to_http_reply(resp).await
}

pub async fn oauth_callback_op(
    state: &AppState,
    provider: String,
    ctx: &RequestContext,
    query: CallbackQuery,
) -> Result<HttpReply, AppError> {
    let resp = oauth_callback(
        State(state.clone()),
        Path(provider),
        ctx.headers.clone(),
        PeerAddr(ctx.peer),
        Query(query),
    )
    .await;
    response_to_http_reply(resp).await
}

pub async fn oauth_callback_post_op(
    state: &AppState,
    provider: String,
    ctx: &RequestContext,
    form: AppleCallbackForm,
) -> Result<HttpReply, AppError> {
    let resp = oauth_callback_post(
        State(state.clone()),
        Path(provider),
        ctx.headers.clone(),
        PeerAddr(ctx.peer),
        Form(form),
    )
    .await;
    response_to_http_reply(resp).await
}

pub async fn link_account_op(
    state: &AppState,
    auth_user: AuthUser,
    provider: String,
    ctx: &RequestContext,
    req: LinkRequest,
) -> Result<HttpReply, AppError> {
    let resp = link_account(
        State(state.clone()),
        auth_user,
        Path(provider),
        ctx.headers.clone(),
        PeerAddr(ctx.peer),
        Json(req),
    )
    .await;
    response_to_http_reply(resp).await
}

pub async fn unlink_account_op(
    state: &AppState,
    auth_user: AuthUser,
    provider: String,
    ctx: &RequestContext,
    req: FreshProofRequest,
) -> Result<HttpReply, AppError> {
    let resp = unlink_account(
        State(state.clone()),
        auth_user,
        Path(provider),
        ctx.headers.clone(),
        PeerAddr(ctx.peer),
        Ok(Json(req)),
    )
    .await;
    response_to_http_reply(resp).await
}

async fn response_to_http_reply(response: Response) -> Result<HttpReply, AppError> {
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, OAUTH_BODY_LIMIT)
        .await
        .map_err(|_| AppError::Internal)?;
    let headers = parts
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok(HttpReply {
        status: parts.status,
        headers,
        body: bytes,
    })
}

/// POST /auth/oauth/{provider}/link (and /api/auth/oauth/{provider}/link)
///
/// Links a new external identity to the authenticated user.
pub async fn link_account(
    State(state): State<AppState>,
    AuthUser { user_id, .. }: AuthUser,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    Json(req): Json<LinkRequest>,
) -> Response {
    if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
        return oauth_error_response(&state, &provider, AppError::OAuthProviderNotFound);
    }
    let rate_ip = client_ip(&headers, peer.0, state.config.trust_proxy_hops);
    if let Some(resp) = enforce_oauth_rate_limit(&state, &rate_ip, &provider, "link").await {
        return resp;
    }
    let cookie_header = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let account = match state
        .oauth_service
        .link_account_identity(user_id, &provider, &req.code, &req.state, cookie_header)
        .await
    {
        Ok(acc) => acc,
        Err(e) => return oauth_error_response(&state, &provider, e),
    };
    let mut resp = Json(account).into_response();
    clear_state_cookie(&mut resp, &state, &provider);
    resp
}

/// POST /auth/oauth/{provider}/unlink (and /api/auth/oauth/{provider}/unlink)
///
/// Unlinks an external identity, preventing lockout if no password remains. Requires a
/// fresh-auth proof (the current password or a live TOTP code) and charges the shared
/// `totp:ip`/`totp:user` budgets, so a stolen session cookie alone cannot remove a sign-in
/// method. The proof is checked before the service's last-factor guard runs, and a password
/// proof is re-checked against the live credential under the `users` row lock so a reset
/// that committed while Argon2 ran cannot authorise the unlink. The residual window is the
/// gap between that check and the service's own row lock: closing it needs the verified PHC
/// threaded into `OAuthService::unlink_account`, which is outside this handler boundary.
pub async fn unlink_account(
    State(state): State<AppState>,
    AuthUser { user_id, .. }: AuthUser,
    Path(provider): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<FreshProofRequest>, JsonRejection>,
) -> Response {
    if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
        return oauth_error_response(&state, &provider, AppError::OAuthProviderNotFound);
    }

    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let proof = match request.into_proof() {
        Ok(proof) => proof,
        Err(error) => return service_error_response(error),
    };

    let client_ip = client_ip(&headers, peer.0, state.config.trust_proxy_hops);
    if let Err(exceeded) = charge_totp_proof_budgets(&state, user_id, &client_ip).await {
        return op_response(Err(totp_budget_exceeded_error(&client_ip, exceeded)));
    }
    let verified = match verify_fresh_proof(&state, user_id, &proof, &client_ip).await {
        Ok(verified) => verified,
        Err(error) => return service_error_response(error),
    };
    if let VerifiedProof::Password(verified_hash) = &verified
        && let Err(error) = ensure_password_proof_current(&state, user_id, verified_hash).await
    {
        return service_error_response(error);
    }

    if let Err(e) = state.oauth_service.unlink_account(user_id, &provider).await {
        return oauth_error_response(&state, &provider, e);
    }
    Json(MessageResponse {
        message: "account unlinked",
    })
    .into_response()
}

/// Constructs the OAuth sub-router.
pub fn routes(state: AppState) -> Router {
    let authenticated_csrf_routes = Router::new()
        .route(
            "/oauth/{provider}/link/initiate",
            axum::routing::post(oauth_link_initiate),
        )
        .route(
            "/oauth/{provider}/link",
            axum::routing::post(link_account)
                .layer(axum::extract::DefaultBodyLimit::max(OAUTH_BODY_LIMIT)),
        )
        .route(
            "/oauth/{provider}/unlink",
            axum::routing::post(unlink_account)
                .layer(axum::extract::DefaultBodyLimit::max(OAUTH_BODY_LIMIT)),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    let authenticated_read_routes = Router::new()
        .route("/oauth/accounts", axum::routing::get(list_accounts))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    // Login initiation is public but must not be a state-changing GET: CSRF only, no auth.
    let public_oauth_routes = Router::new()
        .route("/oauth/{provider}", axum::routing::post(oauth_initiate))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ));

    // Callbacks stay CSRF-exempt: the signed state binds them (Apple `form_post` too).
    let public_oauth_callback_routes = Router::new().route(
        "/oauth/{provider}/callback",
        axum::routing::get(oauth_callback)
            .post(oauth_callback_post)
            .layer(axum::extract::DefaultBodyLimit::max(OAUTH_BODY_LIMIT)),
    );

    public_oauth_routes
        .merge(public_oauth_callback_routes)
        .merge(authenticated_read_routes)
        .merge(authenticated_csrf_routes)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_oauth_redirect_sanitizes_correctly() {
        assert_eq!(safe_oauth_redirect("/dashboard"), "/dashboard");
        assert_eq!(safe_oauth_redirect("/app/home?tab=1"), "/app/home?tab=1");
        assert_eq!(safe_oauth_redirect("https://evil.com"), "/");
        assert_eq!(safe_oauth_redirect("//evil.com"), "/");
        assert_eq!(safe_oauth_redirect("/\\evil.com"), "/");
        assert_eq!(safe_oauth_redirect(""), "/");
        assert_eq!(safe_oauth_redirect("relative/path"), "/");
        assert_eq!(safe_oauth_redirect("/with space"), "/");
        assert_eq!(safe_oauth_redirect("/with\ttab"), "/");
        assert_eq!(safe_oauth_redirect("/with\rnewline"), "/");
        assert_eq!(safe_oauth_redirect("/with\nnewline"), "/");
        assert_eq!(safe_oauth_redirect("/back\\slash"), "/");
        assert_eq!(safe_oauth_redirect("/\0evil"), "/");
        assert_eq!(safe_oauth_redirect("/\u{7}bell"), "/");
        assert_eq!(safe_oauth_redirect("/\u{7f}del"), "/");
    }

    #[test]
    fn test_safe_oauth_redirect_rejects_percent_encoded_and_all_c0_controls() {
        // Percent-encoded separators are not decoded here; they stay inert path text.
        assert_eq!(safe_oauth_redirect("/%2F%2Fevil.com"), "/%2F%2Fevil.com");
        assert_eq!(safe_oauth_redirect("/%5Cevil.com"), "/%5Cevil.com");
        assert_eq!(
            safe_oauth_redirect("/%252F%252Fevil.com"),
            "/%252F%252Fevil.com"
        );

        for control in 0u8..=0x1f {
            let target = format!("/x{}y", char::from(control));
            assert_eq!(
                safe_oauth_redirect(&target),
                "/",
                "C0 control {control:#04x} must be rejected"
            );
        }
    }

    #[test]
    fn test_header_value_rejects_unencodable_cookie_bytes() {
        // Probe result: `HeaderValue::from_str` rejects C0 controls and DEL
        // but accepts obs-text (>= 0x80), which `is_valid_cookie_path` also
        // permits. A boot-validated config therefore rarely trips the `Err`
        // arm; the reachable surface is validate-bypass construction and any
        // future input, and the defect is the silent drop itself.
        assert!(header::HeaderValue::from_str("oauth_state=abc; Path=/\n").is_err());
        assert!(header::HeaderValue::from_str("oauth_state=abc; Path=/\u{7f}").is_err());
        assert!(header::HeaderValue::from_str("oauth_state=abc; Path=/\u{80}").is_ok());
    }

    #[test]
    fn test_totp_challenge_cookie_is_httponly_and_bounded() {
        let session = crate::config::SessionConfig::default();
        let cookie = build_totp_challenge_cookie(&session, "abc123", 600)
            .expect("cookie")
            .to_str()
            .expect("ascii")
            .to_string();
        assert!(cookie.starts_with("totp_challenge=abc123"));
        assert!(cookie.contains("Max-Age=600"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Path=/"));
        assert!(
            cookie.contains("Secure"),
            "the default session config is Secure"
        );

        let insecure = crate::config::SessionConfig {
            cookie_secure: false,
            ..Default::default()
        };
        let cookie = build_totp_challenge_cookie(&insecure, "abc123", 600)
            .expect("cookie")
            .to_str()
            .expect("ascii")
            .to_string();
        assert!(!cookie.contains("Secure"), "Secure follows the config");

        // A scoped session cookie path must not hide the challenge from the destination.
        let scoped = crate::config::SessionConfig {
            cookie_path: "/auth".to_string(),
            ..Default::default()
        };
        let cookie = build_totp_challenge_cookie(&scoped, "abc123", 600)
            .expect("cookie")
            .to_str()
            .expect("ascii")
            .to_string();
        assert!(
            cookie.contains("Path=/;"),
            "challenge cookie stays root-scoped"
        );
        assert!(!cookie.contains("Path=/auth"));
    }

    #[test]
    fn test_append_set_cookie_attaches_valid_value() {
        let mut resp = StatusCode::FOUND.into_response();
        let cookie = "oauth_state=abc; Path=/; Max-Age=600; HttpOnly; SameSite=Lax";
        append_set_cookie(&mut resp, cookie);
        let attached = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>();
        assert_eq!(attached, [cookie]);
    }

    #[test]
    fn test_append_set_cookie_drops_unencodable_value() {
        let mut resp = StatusCode::FOUND.into_response();
        append_set_cookie(&mut resp, "oauth_state=abc; Path=/\n");
        assert!(
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .next()
                .is_none()
        );
    }

    #[test]
    fn test_append_set_cookie_logs_unencodable_value() {
        use std::sync::{Arc, Mutex};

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
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer({
                let sink = sink.clone();
                move || sink.clone()
            })
            .finish();
        let logged = || String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();

        tracing::subscriber::with_default(subscriber, || {
            let mut resp = StatusCode::FOUND.into_response();
            append_set_cookie(&mut resp, "oauth_state=abc; Path=/; Max-Age=600");
            assert!(logged().is_empty());

            let mut resp = StatusCode::FOUND.into_response();
            append_set_cookie(&mut resp, "oauth_state=secretvalue9zqx; Path=/\n");
            let out = logged();
            assert!(out.contains("cookie_build_failed"), "missing event: {out}");
            assert!(out.contains("oauth_state"), "missing kind: {out}");
            assert!(!out.contains("secretvalue9zqx"), "value leaked: {out}");
        });
    }

    #[test]
    fn test_check_redirect_url_caps_length() {
        assert!(check_redirect_url(None).unwrap().is_none());

        let at_limit = format!("/{}", "a".repeat(MAX_REDIRECT_URL_LEN - 1));
        assert_eq!(at_limit.len(), MAX_REDIRECT_URL_LEN);
        assert!(check_redirect_url(Some(at_limit)).is_ok());

        let over_limit = format!("/{}", "a".repeat(MAX_REDIRECT_URL_LEN));
        assert!(matches!(
            check_redirect_url(Some(over_limit)),
            Err(AppError::ValidationError(_))
        ));
    }

    #[test]
    fn test_wants_oauth_json_matches_exact_media_type() {
        let with_accept = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, header::HeaderValue::from_static(value));
            headers
        };

        assert!(wants_oauth_json(&with_accept("application/json"), None));
        assert!(wants_oauth_json(
            &with_accept("text/html, application/json; q=0.9"),
            None
        ));
        assert!(wants_oauth_json(&with_accept("APPLICATION/JSON"), None));
        assert!(!wants_oauth_json(&with_accept("application/jsonx"), None));
        assert!(!wants_oauth_json(
            &with_accept("text/plain;note=application/json"),
            None
        ));
        assert!(!wants_oauth_json(&HeaderMap::new(), None));
        assert!(wants_oauth_json(&HeaderMap::new(), Some("bearer")));

        // Split Accept fields form one list; a match in any field counts.
        let mut split = HeaderMap::new();
        split.append(
            header::ACCEPT,
            header::HeaderValue::from_static("text/html"),
        );
        split.append(
            header::ACCEPT,
            header::HeaderValue::from_static("application/json; q=0.9"),
        );
        assert!(wants_oauth_json(&split, None));

        let mut split_html = HeaderMap::new();
        split_html.append(
            header::ACCEPT,
            header::HeaderValue::from_static("text/html"),
        );
        split_html.append(
            header::ACCEPT,
            header::HeaderValue::from_static("text/plain"),
        );
        assert!(!wants_oauth_json(&split_html, None));

        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert("x-auth-type", header::HeaderValue::from_static("bearer"));
        assert!(wants_oauth_json(&bearer_headers, None));
    }

    #[tokio::test]
    async fn test_initiate_response_json_and_redirect_arms() {
        let cookie = "oauth_state=abc; Path=/; Max-Age=600; HttpOnly; SameSite=Lax";
        let url = "https://accounts.google.com/o/oauth2/v2/auth?state=abc";

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static("application/json"),
        );
        let resp = initiate_response(&headers, url.to_string(), cookie);
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::LOCATION).is_none());
        let attached = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>();
        assert_eq!(attached, [cookie]);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["authorize_url"], url);

        // text/html in the first Accept field must not mask application/json
        // in a second field.
        let mut split_headers = HeaderMap::new();
        split_headers.append(
            header::ACCEPT,
            header::HeaderValue::from_static("text/html"),
        );
        split_headers.append(
            header::ACCEPT,
            header::HeaderValue::from_static("application/json"),
        );
        let resp = initiate_response(&split_headers, url.to_string(), cookie);
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::LOCATION).is_none());
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["authorize_url"], url);

        let resp = initiate_response(&HeaderMap::new(), url.to_string(), cookie);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(url)
        );
        let attached = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>();
        assert_eq!(attached, [cookie]);
    }

    #[test]
    fn test_callback_session_conflict_only_for_a_different_live_user() {
        let resolved = Uuid::new_v4();
        let session = |user_id: Uuid| {
            let now = chrono::Utc::now();
            Session {
                id: Uuid::new_v4(),
                user_id,
                token_hash: "hash".to_string(),
                created_at: now,
                last_active_at: now,
                absolute_expires_at: now + chrono::Duration::hours(1),
                session_type: "cookie".to_string(),
                csrf_token: Some("csrf".to_string()),
            }
        };

        // Absent cookie: no live authority, never a conflict.
        assert!(!callback_session_conflict(None, resolved));

        // Same user: the callback may refresh its own session.
        let same = session(resolved);
        assert!(!callback_session_conflict(Some(&same), resolved));

        // Different user: the callback must not overwrite the live session.
        let other = session(Uuid::new_v4());
        assert!(callback_session_conflict(Some(&other), resolved));
    }

    #[test]
    fn test_presented_session_lookup_only_absence_means_no_authority() {
        let now = chrono::Utc::now();
        let live = Session {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            token_hash: "hash".to_string(),
            created_at: now,
            last_active_at: now,
            absolute_expires_at: now + chrono::Duration::hours(1),
            session_type: "cookie".to_string(),
            csrf_token: Some("csrf".to_string()),
        };

        assert!(matches!(classify_presented_session(Ok(live)), Ok(Some(_))));
        // Explicit absence is the only outcome that means "no live authority".
        assert!(matches!(
            classify_presented_session(Err(AppError::SessionNotFound)),
            Ok(None)
        ));
        assert!(matches!(
            classify_presented_session(Err(AppError::SessionExpired)),
            Ok(None)
        ));
        // Any other lookup failure must fail closed, never read as absent.
        assert!(matches!(
            classify_presented_session(Err(AppError::Internal)),
            Err(AppError::Internal)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_oauth_initiate_then_callback_pass_single_attempt_budget() {
        use crate::config::Config;
        use sqlx::PgPool;

        let mut cfg = Config::default();
        cfg.rate_limit.enabled = true;
        cfg.rate_limit.max_attempts = 1;
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let mut state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        state.rate_limiter = Arc::new(
            crate::ratelimit::RateLimiter::with_config(
                state.config.rate_limit.clone(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );

        check_oauth_rate_limit(&state, "203.0.113.9", "google", "initiate")
            .await
            .unwrap();
        check_oauth_rate_limit(&state, "203.0.113.9", "google", "callback")
            .await
            .unwrap();
        assert!(matches!(
            check_oauth_rate_limit(&state, "203.0.113.9", "google", "initiate").await,
            Err(AppError::RateLimitExceeded)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_link_account_enforces_oauth_rate_limit() {
        use crate::config::Config;
        use sqlx::PgPool;

        let mut cfg = Config::default();
        cfg.rate_limit.enabled = true;
        cfg.rate_limit.max_attempts = 1;
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let mut state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        state.rate_limiter = Arc::new(
            crate::ratelimit::RateLimiter::with_config(
                state.config.rate_limit.clone(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );

        let ip = "203.0.113.7";
        state
            .rate_limiter
            .check_rate_limit(&rate_limit_key("oauth:link:google", ip))
            .await
            .unwrap();

        let resp = link_account(
            State(state),
            AuthUser {
                user_id: Uuid::new_v4(),
                session_hash: "hash".to_string(),
                session_type: "cookie".to_string(),
            },
            Path("google".to_string()),
            HeaderMap::new(),
            PeerAddr(Some("203.0.113.7:4000".parse().unwrap())),
            Json(LinkRequest {
                code: "code".to_string(),
                state: "state".to_string(),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("Retry-After header on 429");
        assert!(retry_after >= 1);
        assert!(
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap_or("").contains("Max-Age=0"))
        );
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_oauth_initiate_rate_limit_includes_retry_after() {
        use crate::config::Config;
        use sqlx::PgPool;

        let mut cfg = Config::default();
        cfg.rate_limit.enabled = true;
        cfg.rate_limit.max_attempts = 1;
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let mut state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        state.rate_limiter = Arc::new(
            crate::ratelimit::RateLimiter::with_config(
                state.config.rate_limit.clone(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );

        let ip = "203.0.113.11";
        state
            .rate_limiter
            .check_rate_limit(&rate_limit_key("oauth:initiate:google", ip))
            .await
            .unwrap();

        let resp = oauth_initiate(
            State(state),
            Path("google".to_string()),
            HeaderMap::new(),
            PeerAddr(Some(format!("{ip}:4000").parse().unwrap())),
            Query(InitiateQuery { redirect_url: None }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("Retry-After header on 429");
        assert!(retry_after >= 1);
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_oauth_callback_rate_limit_includes_retry_after() {
        use crate::config::Config;
        use sqlx::PgPool;

        let mut cfg = Config::default();
        cfg.rate_limit.enabled = true;
        cfg.rate_limit.max_attempts = 1;
        let pool = PgPool::connect_lazy("postgres://localhost/test").unwrap();
        let mut state = AppState::with_configs_and_dispatcher(pool, cfg, None).unwrap();
        state.rate_limiter = Arc::new(
            crate::ratelimit::RateLimiter::with_config(
                state.config.rate_limit.clone(),
                Arc::new(crate::db::InMemorySharedStateStore::new()),
            )
            .expect("valid rate limit config"),
        );

        let ip = "203.0.113.12";
        state
            .rate_limiter
            .check_rate_limit(&rate_limit_key("oauth:callback:google", ip))
            .await
            .unwrap();

        let resp = oauth_callback(
            State(state),
            Path("google".to_string()),
            HeaderMap::new(),
            PeerAddr(Some(format!("{ip}:4000").parse().unwrap())),
            Query(CallbackQuery {
                code: Some("code".to_string()),
                state: Some("state".to_string()),
                error: None,
                session_type: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("Retry-After header on 429");
        assert!(retry_after >= 1);
    }

    #[cfg(feature = "postgres")]
    fn unlink_test_router() -> Router {
        use axum::{
            body::Body,
            extract::State,
            http::Request,
            middleware::{Next, from_fn_with_state},
            routing::post,
        };
        use sqlx::PgPool;

        let pool = PgPool::connect_lazy("postgres://127.0.0.1:1/postgres").unwrap();
        let state =
            AppState::with_configs_and_dispatcher(pool, crate::config::Config::default(), None)
                .unwrap();
        let user = AuthUser {
            user_id: Uuid::new_v4(),
            session_hash: String::new(),
            session_type: "cookie".to_string(),
        };
        Router::new()
            .route(
                "/oauth/{provider}/unlink",
                post(unlink_account).layer(axum::extract::DefaultBodyLimit::max(OAUTH_BODY_LIMIT)),
            )
            .layer(from_fn_with_state(
                user,
                |State(user): State<AuthUser>, mut req: Request<Body>, next: Next| async move {
                    req.extensions_mut().insert(user);
                    next.run(req).await
                },
            ))
            .with_state(state)
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn unlink_unsupported_provider_returns_404_before_body() {
        use axum::{body::Body, body::to_bytes, http::Request};
        use tower::ServiceExt;

        let req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/oauth/not-a-provider/unlink")
            .header("content-type", "application/json")
            .body(Body::from("{not-json"))
            .unwrap();

        let resp = unlink_test_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: crate::error::ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, crate::error::ErrorCode::OAuthProviderNotFound);
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn unlink_supported_provider_malformed_body_returns_400() {
        use axum::{body::Body, body::to_bytes, http::Request};
        use tower::ServiceExt;

        let req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/oauth/google/unlink")
            .header("content-type", "application/json")
            .body(Body::from("{not-json"))
            .unwrap();

        let resp = unlink_test_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: crate::error::ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, crate::error::ErrorCode::ValidationError);
        assert_eq!(err.message, "Invalid request body");
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn unlink_supported_provider_oversized_body_returns_413() {
        use axum::{body::Body, body::to_bytes, http::Request};
        use tower::ServiceExt;

        let req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/oauth/google/unlink")
            .header("content-type", "application/json")
            .body(Body::from("a".repeat(OAUTH_BODY_LIMIT + 1)))
            .unwrap();

        let resp = unlink_test_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: crate::error::ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, crate::error::ErrorCode::ValidationError);
        assert_eq!(err.message, "Request body too large");
    }
}
