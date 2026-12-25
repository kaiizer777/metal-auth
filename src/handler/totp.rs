//! TOTP two-factor HTTP handlers.
//!
//! `enroll`, `confirm`, and `DELETE /auth/totp` are authenticated cookie
//! mutations and sit behind `require_auth` + CSRF. `enroll` and `DELETE` also
//! demand a fresh-auth proof in the body, so a live session alone is never
//! authority for changing the second factor. `verify` and `backup` authenticate
//! with a body-borne challenge token instead of the session cookie, so they are
//! mounted outside the CSRF layer on purpose.

use std::net::SocketAddr;

use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[cfg(feature = "axum")]
use axum::{
    Json, Router,
    extract::{State, rejection::JsonRejection},
    response::Response,
};

use crate::{
    auth::models::{LoginResponse, MessageResponse},
    config::{AppConfig, SessionConfig, TOTP_CHALLENGE_COOKIE},
    db::{StoreTx, models::is_unusable_password_hash},
    error::AppError,
    handler::{HttpReply, OpError, RequestContext, client_ip},
    middleware::auth::AuthUser,
    ratelimit::RateLimitRejection,
    session::cookie::{build_clear_totp_challenge_cookie, read_session_cookie},
    session::cookie::{set_csrf_cookie, set_session_cookie},
    state::AppState,
    totp::service::FreshAuthProof,
};

#[cfg(feature = "axum")]
use crate::{
    adapter::axum::{
        middleware::{csrf_middleware, require_auth},
        router::PeerAddr,
    },
    handler::{
        auth::{json_rejection_response, method_not_allowed},
        op_response,
    },
};

/// Log prefix for rejections from the verification budgets (`totp:*`).
const TOTP_KEY_PREFIX: &str = "totp";
/// Log prefix for rejections from the enrollment budgets (`totp:enroll:*`).
const ENROLL_KEY_PREFIX: &str = "totp:enroll";
/// Log prefix for rejections from the confirmation budgets (`totp:confirm:*`).
const CONFIRM_KEY_PREFIX: &str = "totp:confirm";

/// `POST /auth/totp/confirm` body.
#[derive(Deserialize)]
pub struct ConfirmTotpRequest {
    pub code: String,
}

// Manual `Debug`: the one-time code must never reach a log or error trace.
impl std::fmt::Debug for ConfirmTotpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmTotpRequest")
            .field("code", &"[redacted]")
            .finish()
    }
}

/// `POST /auth/totp/verify` and `POST /auth/totp/backup` body.
///
/// `challenge_token` may be omitted by browser clients: the HttpOnly
/// `totp_challenge` cookie set by the OAuth callback carries it instead.
#[derive(Deserialize)]
pub struct TwoFactorChallengeRequest {
    pub challenge_token: Option<String>,
    pub code: String,
}

// Manual `Debug`: challenge token and code are live credentials.
impl std::fmt::Debug for TwoFactorChallengeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoFactorChallengeRequest")
            .field(
                "challenge_token",
                &self.challenge_token.as_ref().map(|_| "[redacted]"),
            )
            .field("code", &"[redacted]")
            .finish()
    }
}

impl TwoFactorChallengeRequest {
    /// Body token wins; a browser that cannot read the HttpOnly cookie falls back to it.
    /// Returns the token and whether it came from the cookie.
    fn challenge_token(&self, headers: &HeaderMap) -> Option<(String, bool)> {
        match self.challenge_token.as_deref().filter(|t| !t.is_empty()) {
            Some(token) => Some((token.to_owned(), false)),
            None => read_session_cookie(headers, TOTP_CHALLENGE_COOKIE).map(|t| (t, true)),
        }
    }
}

/// Body of the routes that take a fresh-auth proof — `totp_enroll`,
/// `totp_disable`, and OAuth `unlink_account`: exactly one fresh-auth proof.
#[derive(Deserialize)]
pub struct FreshProofRequest {
    pub password: Option<String>,
    pub totp_code: Option<String>,
}

// Manual `Debug`: both fields carry a live credential.
impl std::fmt::Debug for FreshProofRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreshProofRequest")
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl FreshProofRequest {
    /// Reject an absent, blank, or ambiguous proof before any rate-limit budget is spent.
    pub(crate) fn into_proof(self) -> Result<FreshAuthProof, AppError> {
        match (self.password, self.totp_code) {
            (Some(password), None) if !password.is_empty() => {
                Ok(FreshAuthProof::Password(password))
            }
            (None, Some(code)) if !code.is_empty() => Ok(FreshAuthProof::TotpCode(code)),
            _ => Err(AppError::ValidationError(
                "provide exactly one of password or totp_code".into(),
            )),
        }
    }
}

/// Audit label for the factor that authorised a fresh proof.
fn proof_method(proof: &FreshAuthProof) -> &'static str {
    match proof {
        FreshAuthProof::Password(_) => "password",
        FreshAuthProof::TotpCode(_) => "totp_code",
    }
}

/// A TOTP verification budget that refused a fresh proof, with the dimension that refused.
pub(crate) struct TotpBudgetExceeded {
    pub dimension: &'static str,
    pub rejection: RateLimitRejection,
}

/// Charge `totp:ip` then `totp:user` for a fresh proof.
///
/// Shared by the routes that act on the whole account (disable, OAuth unlink); enrollment
/// keeps its own `totp:enroll:*` budgets.
pub(crate) async fn charge_totp_proof_budgets(
    state: &AppState,
    user_id: Uuid,
    client_ip: &str,
) -> Result<(), TotpBudgetExceeded> {
    if let Err(rejection) = state
        .rate_limiter
        .check_totp_ip_limit(client_ip, &state.config.totp)
        .await
    {
        return Err(TotpBudgetExceeded {
            dimension: "ip",
            rejection,
        });
    }
    if let Err(rejection) = state
        .rate_limiter
        .check_totp_user_limit(user_id, &state.config.totp)
        .await
    {
        return Err(TotpBudgetExceeded {
            dimension: "user",
            rejection,
        });
    }
    Ok(())
}

/// Turn a `totp:ip`/`totp:user` budget rejection into the 429 neutral failure.
pub(crate) fn totp_budget_exceeded_error(client_ip: &str, exceeded: TotpBudgetExceeded) -> OpError {
    totp_rate_limit_exceeded_error(
        client_ip,
        TOTP_KEY_PREFIX,
        exceeded.dimension,
        exceeded.rejection,
    )
}

/// A fresh proof that verified, carrying the PHC string Argon2 accepted for a password.
///
/// The PHC string is a credential snapshot: it stays inside the proof plumbing, is never
/// logged, and is compared constant-time against the row a mutation later locks.
pub(crate) enum VerifiedProof {
    Password(String),
    TotpCode,
}

/// Verify a fresh proof: the current password or a live TOTP code.
///
/// The code branch burns the code through [`crate::totp::service::TotpService::verify_totp`],
/// so a code spent here cannot authorise a second action. The password branch compares the
/// stored PHC string off the executor; an absent or OAuth-provisioned (`$unusable$`) hash is
/// `InvalidCredentials`, never a 500 from Argon2 failing to parse it.
pub(crate) async fn verify_fresh_proof(
    state: &AppState,
    user_id: Uuid,
    proof: &FreshAuthProof,
    client_ip: &str,
) -> Result<VerifiedProof, AppError> {
    match proof {
        FreshAuthProof::Password(password) => verify_password_proof(state, user_id, password)
            .await
            .map(VerifiedProof::Password),
        FreshAuthProof::TotpCode(code) => {
            state
                .totp_service
                .verify_totp(user_id, code, client_ip)
                .await?;
            Ok(VerifiedProof::TotpCode)
        }
    }
}

/// A parseable PHC string carrying the configured Argon2id cost.
///
/// Spent when the stored hash is absent or an `$unusable$` sentinel, so such a failure pays
/// the same Argon2 work as a wrong password instead of returning early on a timing oracle
/// for "this account has a usable password". The salt and tag are fixed filler: the result
/// is discarded, only the cost matters.
fn dummy_password_hash(config: &AppConfig) -> String {
    format!(
        "$argon2id$v=19$m={},t={},p={}$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        config.argon2_m_cost, config.argon2_t_cost, config.argon2_p_cost
    )
}

/// Verify the password and return the PHC string that was accepted.
async fn verify_password_proof(
    state: &AppState,
    user_id: Uuid,
    password: &str,
) -> Result<String, AppError> {
    let stored = state
        .store()
        .users()
        .get_user_by_id(user_id)
        .await?
        .map(|user| user.password_hash);

    let (password_hash, usable) = match stored {
        Some(hash) if !is_unusable_password_hash(&hash) => (hash, true),
        _ => (dummy_password_hash(&state.config.auth), false),
    };

    let password = password.to_owned();
    let outcome = tokio::task::spawn_blocking(move || {
        crate::crypto::verify_password(&password, &password_hash)
            .map(|verified| (verified, password_hash))
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "password verification task failed");
        AppError::Internal
    })?;

    let (verified, verified_hash) = match outcome {
        Ok(pair) => pair,
        Err(err) if usable => return Err(err),
        Err(_) => return Err(AppError::InvalidCredentials),
    };

    if usable && verified {
        Ok(verified_hash)
    } else {
        Err(AppError::InvalidCredentials)
    }
}

/// `POST /auth/totp/enroll`
///
/// Rotates the pending secret and returns the QR URI plus the backup codes once.
/// Requires the current account password. A TOTP code cannot authorise enrolment: with no
/// enabled factor there is none to verify, and an enabled one refuses re-enrolment, so the
/// code branch is rejected as a 400 `VALIDATION_ERROR` before any budget is spent rather
/// than burning a code on a dead path. A missing, blank, or ambiguous proof is rejected the
/// same way. Refuses unverified emails and an already enabled secret. Rate-limited like every
/// other TOTP route: enrollment spends ten Argon2id hashes on the shared blocking pool, so an
/// unthrottled reroll loop is a CPU-exhaustion vector for the whole instance. Its own
/// `totp:enroll:*` keys keep that throttle off the budget code verification needs. The verified
/// password proof is re-checked against the live credential under the `users` row lock (see
/// `ensure_password_proof_current`); the residual window is the gap between that commit and
/// `enroll_totp` acquiring its own lock.
pub async fn totp_enroll_op(
    state: &AppState,
    auth_user: &AuthUser,
    ctx: &RequestContext,
    request: FreshProofRequest,
) -> Result<HttpReply, OpError> {
    let proof = request.into_proof()?;
    if matches!(&proof, FreshAuthProof::TotpCode(_)) {
        return Err(AppError::ValidationError(
            "totp_code cannot authorise enrolment; provide the account password".into(),
        )
        .into());
    }

    let ip = client_ip(&ctx.headers, ctx.peer, state.config.trust_proxy_hops);
    let ua = user_agent(&ctx.headers);

    if let Err(rejection) = state
        .rate_limiter
        .check_totp_enroll_ip_limit(&ip, &state.config.totp)
        .await
    {
        return Err(totp_rate_limit_exceeded_error(
            &ip,
            ENROLL_KEY_PREFIX,
            "ip",
            rejection,
        ));
    }
    if let Err(rejection) = state
        .rate_limiter
        .check_totp_enroll_user_limit(auth_user.user_id, &state.config.totp)
        .await
    {
        return Err(totp_rate_limit_exceeded_error(
            &ip,
            ENROLL_KEY_PREFIX,
            "user",
            rejection,
        ));
    }

    let verified = verify_fresh_proof(state, auth_user.user_id, &proof, &ip).await?;
    if let VerifiedProof::Password(verified_hash) = &verified {
        ensure_password_proof_current(state, auth_user.user_id, verified_hash).await?;
    }

    let enrollment = state.totp_service.enroll_totp(auth_user.user_id).await?;
    tracing::info!(
        target: "security_event",
        event = "totp_enrolled",
        user_id = %auth_user.user_id,
        ip = %ip,
        user_agent = %ua,
    );
    Ok(HttpReply::json(StatusCode::OK, &enrollment)?)
}

#[cfg(feature = "axum")]
pub async fn totp_enroll(
    State(state): State<AppState>,
    auth_user: AuthUser,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<FreshProofRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(totp_enroll_op(&state, &auth_user, &ctx, request).await)
}

/// `POST /auth/totp/confirm`
///
/// Verifies the first code against the pending secret and enables 2FA. One code check, unlike
/// enrollment's ten Argon2id hashes, so it charges its own `totp:confirm:*` budget: neither
/// step can exhaust the other's attempts.
pub async fn totp_confirm_op(
    state: &AppState,
    auth_user: &AuthUser,
    ctx: &RequestContext,
    request: ConfirmTotpRequest,
) -> Result<HttpReply, OpError> {
    let ip = client_ip(&ctx.headers, ctx.peer, state.config.trust_proxy_hops);

    if let Err(rejection) = state
        .rate_limiter
        .check_totp_confirm_ip_limit(&ip, &state.config.totp)
        .await
    {
        return Err(totp_rate_limit_exceeded_error(
            &ip,
            CONFIRM_KEY_PREFIX,
            "ip",
            rejection,
        ));
    }
    if let Err(rejection) = state
        .rate_limiter
        .check_totp_confirm_user_limit(auth_user.user_id, &state.config.totp)
        .await
    {
        return Err(totp_rate_limit_exceeded_error(
            &ip,
            CONFIRM_KEY_PREFIX,
            "user",
            rejection,
        ));
    }

    state
        .totp_service
        .confirm_enrollment(auth_user.user_id, &request.code, &ip)
        .await?;

    tracing::info!(
        target: "security_event",
        event = "totp_confirmed",
        user_id = %auth_user.user_id,
        ip = %ip,
        user_agent = %user_agent(&ctx.headers),
    );
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new("totp confirmed"),
    )?)
}

#[cfg(feature = "axum")]
pub async fn totp_confirm(
    State(state): State<AppState>,
    auth_user: AuthUser,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<ConfirmTotpRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(totp_confirm_op(&state, &auth_user, &ctx, request).await)
}

/// `POST /auth/totp/backup`
///
/// Same lifecycle as [`totp_verify`] with a single-use backup code as the factor. The
/// Argon2id match runs before the transaction; only its removal is transactional.
pub async fn totp_backup_op(
    state: &AppState,
    ctx: &RequestContext,
    request: TwoFactorChallengeRequest,
) -> Result<HttpReply, OpError> {
    totp_backup_inner(state, &ctx.headers, ctx.peer, request).await
}

#[cfg(feature = "axum")]
pub async fn totp_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<TwoFactorChallengeRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(totp_backup_op(&state, &ctx, request).await)
}

async fn totp_backup_inner(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    request: TwoFactorChallengeRequest,
) -> Result<HttpReply, OpError> {
    let Some((challenge_token, from_cookie)) = request.challenge_token(headers) else {
        return Err(AppError::ValidationError("challenge_token is required".into()).into());
    };

    let client_ip = client_ip(headers, peer, state.config.trust_proxy_hops);
    let user_id = match challenge_user_id(state, &client_ip, &challenge_token).await {
        Ok(user_id) => user_id,
        Err(rejection) => {
            let error = rejection.into_op_error(&client_ip);
            return finish_challenge_reply(Err(error), from_cookie, &state.config.session);
        }
    };

    let matched_hash = state
        .totp_service
        .match_backup_code(user_id, &request.code)
        .await?;

    let reply = redeem_challenge(
        state,
        headers,
        &client_ip,
        user_id,
        &challenge_token,
        PresentedFactor::BackupCode(matched_hash),
        VerifiedFactor::BackupCode,
    )
    .await
    .map_err(OpError::from);
    finish_challenge_reply(reply, from_cookie, &state.config.session)
}

/// `DELETE /auth/totp`
///
/// Requires a fresh-auth proof: the current password or a live TOTP code. A missing,
/// blank, or ambiguous proof is a 400 `VALIDATION_ERROR` before any budget is spent.
/// A rejected proof keeps the status of the check that rejected it: a wrong password
/// fails a credential comparison, so 401 `INVALID_CREDENTIALS`; a wrong TOTP code is
/// reported by the shared code check as 400 `TOTP_CODE_INVALID`, same as every other
/// code verification. An exhausted `totp:ip`/`totp:user` budget is a 429
/// `TOTP_RATE_LIMIT_EXCEEDED` carrying `Retry-After` when the rejection reports a duration.
/// An absent session is rejected by `require_auth` before this runs.
pub async fn totp_disable_op(
    state: &AppState,
    auth_user: &AuthUser,
    ctx: &RequestContext,
    request: FreshProofRequest,
) -> Result<HttpReply, OpError> {
    let proof = request.into_proof()?;
    let method = proof_method(&proof);
    let ip = client_ip(&ctx.headers, ctx.peer, state.config.trust_proxy_hops);

    if let Err(exceeded) = charge_totp_proof_budgets(state, auth_user.user_id, &ip).await {
        return Err(totp_budget_exceeded_error(&ip, exceeded));
    }

    state
        .totp_service
        .disable_totp(auth_user.user_id, proof, &ip)
        .await?;

    tracing::info!(
        target: "security_event",
        event = "totp_disabled",
        user_id = %auth_user.user_id,
        ip = %ip,
        user_agent = %user_agent(&ctx.headers),
        method = method,
    );
    Ok(HttpReply::json(
        StatusCode::OK,
        &MessageResponse::new("two-factor authentication disabled"),
    )?)
}

#[cfg(feature = "axum")]
pub async fn totp_disable(
    State(state): State<AppState>,
    auth_user: AuthUser,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<FreshProofRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(totp_disable_op(&state, &auth_user, &ctx, request).await)
}

/// 429 for either TOTP dimension.
///
/// `Retry-After` comes from the rejection value itself, so the header always describes the
/// decision that produced it rather than whatever the key holds by the time the response is
/// built. A window rejection carries the remaining time of the attempt that tripped it;
/// capacity exhaustion carries none, so that response omits the header instead of
/// inventing a duration (RFC 6585 §4 permits either).
fn totp_rate_limit_exceeded_error(
    client_ip: &str,
    key_prefix: &'static str,
    dimension: &'static str,
    rejection: RateLimitRejection,
) -> OpError {
    let retry_after_secs = rejection.retry_after();

    tracing::warn!(
        event = "rate_limit_exceeded",
        ip = %client_ip,
        key_prefix,
        dimension,
        retry_after_secs = ?retry_after_secs,
    );

    let error = OpError::from(AppError::TotpRateLimitExceeded);
    match retry_after_secs {
        Some(secs) => error.with_header(header::RETRY_AFTER, header::HeaderValue::from(secs)),
        None => error,
    }
}

/// Why [`challenge_user_id`] refused a challenge.
enum ChallengeRejection {
    /// A verification budget is exhausted; `dimension` records which one.
    RateLimited {
        dimension: &'static str,
        rejection: RateLimitRejection,
    },
    /// The challenge token failed validation.
    Service(AppError),
}

impl ChallengeRejection {
    fn into_op_error(self, client_ip: &str) -> OpError {
        match self {
            Self::RateLimited {
                dimension,
                rejection,
            } => totp_budget_exceeded_error(
                client_ip,
                TotpBudgetExceeded {
                    dimension,
                    rejection,
                },
            ),
            Self::Service(error) => OpError::from(error),
        }
    }
}

/// Drop the browser challenge cookie once it cannot be redeemed again: success or a
/// terminal (401) rejection. A wrong code keeps it so the user can retry.
fn finish_challenge_reply(
    reply: Result<HttpReply, OpError>,
    from_cookie: bool,
    session: &SessionConfig,
) -> Result<HttpReply, OpError> {
    let status = match &reply {
        Ok(reply) => reply.status,
        Err(error) => error.status(),
    };
    let terminal = status.is_success() || status == StatusCode::UNAUTHORIZED;
    if !from_cookie || !terminal {
        return reply;
    }

    let cookie = build_clear_totp_challenge_cookie(session).map_err(OpError::from)?;
    match reply {
        Ok(reply) => Ok(reply.with_header(header::SET_COOKIE, cookie)),
        Err(error) => Err(error.with_header(header::SET_COOKIE, cookie)),
    }
}

/// Charge the IP budget, resolve the challenge token without consuming it, then charge the
/// user budget. Token validation sits between the dimensions so an unparsable token costs
/// the IP budget only.
async fn challenge_user_id(
    state: &AppState,
    client_ip: &str,
    challenge_token: &str,
) -> Result<Uuid, ChallengeRejection> {
    if let Err(rejection) = state
        .rate_limiter
        .check_totp_ip_limit(client_ip, &state.config.totp)
        .await
    {
        return Err(ChallengeRejection::RateLimited {
            dimension: "ip",
            rejection,
        });
    }

    let user_id = state
        .totp_service
        .validate_two_factor_token(challenge_token)
        .await
        .map_err(ChallengeRejection::Service)?;

    if let Err(rejection) = state
        .rate_limiter
        .check_totp_user_limit(user_id, &state.config.totp)
        .await
    {
        return Err(ChallengeRejection::RateLimited {
            dimension: "user",
            rejection,
        });
    }

    Ok(user_id)
}

/// `POST /auth/totp/verify`
///
/// Order is load-bearing: IP budget, then non-destructive token validation, then the
/// user budget, then the code check. The code check, token consumption, and session insert
/// commit as one unit — see `redeem_challenge`.
pub async fn totp_verify_op(
    state: &AppState,
    ctx: &RequestContext,
    request: TwoFactorChallengeRequest,
) -> Result<HttpReply, OpError> {
    totp_verify_inner(state, &ctx.headers, ctx.peer, request).await
}

#[cfg(feature = "axum")]
pub async fn totp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<TwoFactorChallengeRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match body {
        Ok(body) => body,
        Err(rejection) => return json_rejection_response(rejection),
    };
    let ctx = RequestContext::new(headers, peer.0);
    op_response(totp_verify_op(&state, &ctx, request).await)
}

async fn totp_verify_inner(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    request: TwoFactorChallengeRequest,
) -> Result<HttpReply, OpError> {
    let Some((challenge_token, from_cookie)) = request.challenge_token(headers) else {
        return Err(AppError::ValidationError("challenge_token is required".into()).into());
    };

    let client_ip = client_ip(headers, peer, state.config.trust_proxy_hops);
    let user_id = match challenge_user_id(state, &client_ip, &challenge_token).await {
        Ok(user_id) => user_id,
        Err(rejection) => {
            let error = rejection.into_op_error(&client_ip);
            return finish_challenge_reply(Err(error), from_cookie, &state.config.session);
        }
    };

    let reply = redeem_challenge(
        state,
        headers,
        &client_ip,
        user_id,
        &challenge_token,
        PresentedFactor::TotpCode(&request.code),
        VerifiedFactor::Totp,
    )
    .await
    .map_err(OpError::from);
    finish_challenge_reply(reply, from_cookie, &state.config.session)
}

/// Which factor redeems the challenge.
enum PresentedFactor<'a> {
    /// Verified inside the redemption transaction, so its counter derives from the same
    /// clock reference as the replay-row prune.
    TotpCode(&'a str),
    /// Matched against the stored hashes before the transaction: Argon2id must never hold
    /// a connection. The matched hash is what the transaction removes.
    BackupCode(String),
}

/// Redeem a challenge as one unit of work.
///
/// Ordering, and what commits when:
/// 1. the factor use — the replay-row insert for a TOTP code, the hash removal for a
///    backup code. This is the single-use arbiter, so it takes the code's row lock first;
/// 2. the challenge-token delete — the single-winner check on the challenge, which also
///    yields the credential snapshot it was minted against;
/// 3. the credential check — locks the user row and compares that snapshot with the live
///    hash. A challenge minted before a reset is rejected here, whatever the reset's timing;
/// 4. the session insert — last, re-running the same compare under the lock already held.
///
/// Committing only after step 4 means a failure anywhere leaves the code unspent and the
/// challenge intact, so the client can retry the same code, and no session can be minted
/// from a code that was not spent. The lock order above — factor, challenge, users — is the
/// same for every redemption and for `reset_password`, so two of them cannot deadlock.
async fn redeem_challenge(
    state: &AppState,
    headers: &HeaderMap,
    client_ip: &str,
    user_id: Uuid,
    challenge_token: &str,
    factor: PresentedFactor<'_>,
    verified: VerifiedFactor,
) -> Result<HttpReply, AppError> {
    let user_agent = user_agent(headers);
    let is_bearer = headers
        .get("x-auth-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("bearer"));
    let session_type = if is_bearer { "bearer" } else { "cookie" };

    enum FactorClone {
        Code(String),
        Backup(String),
    }
    let factor_owned = match factor {
        PresentedFactor::TotpCode(code) => FactorClone::Code(code.to_owned()),
        PresentedFactor::BackupCode(matched_hash) => FactorClone::Backup(matched_hash),
    };
    let challenge_token_owned = challenge_token.to_owned();

    // Whole redemption retries on transient write conflict: the aborted tx
    // rolls back spend + consume, so a retry re-spends cleanly.
    let redeemed = crate::db::with_write_conflict_retry(|| {
        let factor_owned = match &factor_owned {
            FactorClone::Code(code) => FactorClone::Code(code.clone()),
            FactorClone::Backup(matched_hash) => FactorClone::Backup(matched_hash.clone()),
        };
        let challenge_token = challenge_token_owned.clone();
        async move {
            let mut transaction = match state.store().begin().await {
                Ok(transaction) => transaction,
                Err(error) => {
                    tracing::error!(error = %error, "failed to begin challenge redemption");
                    return Err(error);
                }
            };

            let factor_use = match &factor_owned {
                FactorClone::Code(code) => {
                    state
                        .totp_service
                        .verify_and_record_totp(&mut *transaction, user_id, code)
                        .await
                }
                FactorClone::Backup(matched_hash) => {
                    state
                        .totp_service
                        .consume_backup_code(&mut *transaction, user_id, matched_hash)
                        .await
                }
            };
            if let Err(error) = factor_use {
                let _ = transaction.rollback().await;
                return Err(error);
            }

            let credential_snapshot = match state
                .totp_service
                .consume_two_factor_token_in(&mut *transaction, &challenge_token)
                .await
            {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    let _ = transaction.rollback().await;
                    return Err(error);
                }
            };

            // The snapshot the challenge was minted against must still be the live credential.
            // A reset that committed after the mint purges the challenge row, so this catches what
            // a fresh read could not: the challenge was authorized by a credential that no longer
            // exists. A reset committing *now* waits for the user row lock taken here.
            if let Err(error) =
                ensure_credential_matches(&mut *transaction, user_id, &credential_snapshot).await
            {
                let _ = transaction.rollback().await;
                return Err(error);
            }

            let created = match state
                .session_service
                .create_session_in(
                    &mut *transaction,
                    user_id,
                    Some(&credential_snapshot),
                    session_type,
                )
                .await
            {
                Ok(created) => created,
                Err(error) => {
                    let _ = transaction.rollback().await;
                    return Err(error);
                }
            };

            if let Err(error) = transaction.commit().await {
                tracing::error!(error = %error, "failed to commit challenge redemption");
                return Err(error);
            }

            Ok(created)
        }
    })
    .await;

    let (session, raw_id) = match redeemed {
        Ok(created) => created,
        Err(error) => return Err(error),
    };

    tracing::info!(
        target: "security_event",
        event = "session_created",
        user_id = %user_id,
        session_type,
        ip = %client_ip,
        user_agent = %user_agent,
    );
    // `session_id_hash` is a SHA-256 of a 256-bit token, never the token: a correlator,
    // not a credential. Every authentication event carries it; lifecycle events do not.
    tracing::info!(
        target: "security_event",
        event = verified.event(),
        user_id = %user_id,
        ip = %client_ip,
        user_agent = %user_agent,
        session_id_hash = %session.token_hash,
    );

    if is_bearer {
        HttpReply::json(StatusCode::OK, &LoginResponse::with_token(user_id, raw_id))
    } else {
        let mut reply = HttpReply::json(StatusCode::OK, &LoginResponse::new(user_id))?;
        reply = reply.with_header(
            header::SET_COOKIE,
            set_session_cookie(&state.config, raw_id.as_str())?,
        );
        if let Some(csrf) = session.csrf_token.as_deref() {
            reply = reply.with_header(header::SET_COOKIE, set_csrf_cookie(&state.config, csrf)?);
        }
        Ok(reply)
    }
}

/// Reject a challenge whose credential snapshot is no longer the live credential.
///
/// Locks the `users` row in the position redemption already takes it — after the factor use
/// and the challenge delete — which is also the order `reset_password` uses (challenges, then
/// users). Taking it anywhere earlier would invert against reset and deadlock.
///
/// The length guard keeps the constant-time compare from being the only distinction: a
/// different-length value is rejected without reaching `ct_eq`, exactly as
/// `create_session_in` does it. The stored PHC string never leaves this function.
async fn ensure_credential_matches(
    transaction: &mut dyn StoreTx,
    user_id: Uuid,
    snapshot: &str,
) -> Result<(), AppError> {
    let current = transaction
        .users()
        .get_password_hash_locked(user_id)
        .await?;
    if credential_matches(current.as_deref(), snapshot) {
        Ok(())
    } else {
        Err(AppError::TwoFactorTokenInvalid)
    }
}

/// Constant-time comparison of a stored PHC string with the one Argon2 accepted.
///
/// The length guard keeps the constant-time compare from being the only distinction: a
/// different-length value is rejected without reaching `ct_eq`, exactly as
/// `create_session_in` does it.
fn credential_matches(stored: Option<&str>, expected: &str) -> bool {
    match stored {
        Some(stored) if stored.len() == expected.len() => {
            stored.as_bytes().ct_eq(expected.as_bytes()).into()
        }
        _ => false,
    }
}

/// Re-check a verified password proof under the `users` row lock before a mutation.
///
/// The parity target is `disable_totp`, which compares the verified PHC inside the very
/// transaction that mutates. `OAuthService::unlink_account` owns that transaction and its
/// signature is fixed by direct callers, so the handler cannot hand it the PHC. This is the
/// strongest check the handler boundary allows: taking the lock waits out an in-flight
/// reset and rejects a credential superseded while Argon2 ran. The residual window is the
/// gap between this commit and unlink acquiring the row lock.
pub(crate) async fn ensure_password_proof_current(
    state: &AppState,
    user_id: Uuid,
    verified_hash: &str,
) -> Result<(), AppError> {
    let store = state.store().clone();
    let verified_hash = verified_hash.to_owned();
    crate::db::with_write_conflict_retry(|| {
        let store = store.clone();
        let verified_hash = verified_hash.clone();
        async move {
            let mut transaction = store.begin().await?;
            let current = transaction
                .users()
                .get_password_hash_locked(user_id)
                .await?;
            if !credential_matches(current.as_deref(), &verified_hash) {
                let _ = transaction.rollback().await;
                return Err(AppError::InvalidCredentials);
            }
            transaction.commit().await
        }
    })
    .await
}

/// Which factor redeemed the challenge, and therefore which audit event fires.
#[derive(Clone, Copy)]
enum VerifiedFactor {
    Totp,
    BackupCode,
}

impl VerifiedFactor {
    fn event(self) -> &'static str {
        match self {
            Self::Totp => "totp_verified",
            Self::BackupCode => "backup_code_used",
        }
    }
}

/// Best-effort user agent for audit events, `"unknown"` when absent (login convention).
fn user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
}

/// Router for the TOTP endpoints, merged under `/auth` by [`crate::handler::create_router`].
///
/// Fails at startup when the TOTP encryption key is absent or unusable: verification decrypts
/// the stored secret, so a keyless config would answer every challenge with a 503.
///
/// CSRF split is deliberate. `enroll`, `confirm`, and `DELETE /totp` mutate state on an
/// ambient session cookie and sit behind `require_auth` + CSRF (guard outermost, so an
/// anonymous request gets 401 before CSRF can answer 403). `verify` and `backup`
/// authenticate with a body-borne `challenge_token` and carry no ambient authority;
/// inside the CSRF layer a browser holding any unrelated `sid` cookie would be rejected
/// before the challenge is read, while cookie-less clients would still pass.
#[cfg(feature = "axum")]
pub fn routes(state: AppState) -> Result<Router, AppError> {
    super::require_totp_key(Some(&state.config))?;

    let protected = Router::new()
        .route(
            "/totp/enroll",
            axum::routing::post(totp_enroll).fallback(method_not_allowed),
        )
        .route(
            "/totp/confirm",
            axum::routing::post(totp_confirm).fallback(method_not_allowed),
        )
        // No JSON 405 fallback here: this route keeps axum's empty-bodied 405.
        .route("/totp", axum::routing::delete(totp_disable))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ))
        .with_state(state.clone());

    // CSRF-exempt by design: see the type-level note above.
    let public = Router::new()
        .route(
            "/totp/verify",
            axum::routing::post(totp_verify).fallback(method_not_allowed),
        )
        .route(
            "/totp/backup",
            axum::routing::post(totp_backup).fallback(method_not_allowed),
        )
        .with_state(state);

    Ok(protected.merge(public))
}

#[cfg(all(test, feature = "postgres", feature = "axum"))]
mod tests {
    use std::sync::Arc;

    use axum::body::to_bytes;
    use sqlx::PgPool;

    use super::*;
    use crate::{
        config::{Config, TotpConfig},
        crypto::hash_password,
        db::DbPoolOptions,
        email::EmailDispatcher,
        error::ErrorResponse,
    };

    struct DbTestContext {
        state: AppState,
        pool: PgPool,
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }

    async fn setup_db_context() -> Option<DbTestContext> {
        let guard = crate::db::DB_TEST_LOCK.lock().await;
        dotenvy::dotenv().ok();
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) => url,
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
                );
                eprintln!("SKIP: DB-backed totp handler tests need DATABASE_URL");
                return None;
            }
        };
        let pool = crate::db::init_pool_with_options(
            &url,
            DbPoolOptions {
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

        let cfg = Config {
            database_url: url,
            auth: crate::config::AppConfig {
                // No sender in this fixture: TOTP tests never exercise mail.
                require_email_verification: false,
                ..Default::default()
            },
            totp: TotpConfig {
                encryption_key: Some(
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
                ),
                ..TotpConfig::default()
            },
            ..Config::default()
        };
        let dispatcher = Arc::new(EmailDispatcher::new_blocking(
            None,
            std::time::Duration::from_secs(10),
        ));
        let state = AppState::with_dispatcher(pool.clone(), cfg, dispatcher)
            .expect("AppState::with_dispatcher");
        Some(DbTestContext {
            state,
            pool,
            _guard: guard,
        })
    }

    fn fixture_password() -> String {
        format!("Fixture-{}-Aa1!", Uuid::new_v4().simple())
    }

    async fn create_verified_user(ctx: &DbTestContext, password: &str) -> Uuid {
        let password_hash = hash_password(password, &ctx.state.config.auth).expect("hash");
        sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, email_verified) \
             VALUES ($1, $2, TRUE) RETURNING id",
        )
        .bind(format!(
            "handler-totp-{}@example.com",
            Uuid::new_v4().simple()
        ))
        .bind(password_hash)
        .fetch_one(&ctx.pool)
        .await
        .expect("insert user")
    }

    fn auth_user(user_id: Uuid) -> AuthUser {
        AuthUser {
            user_id,
            session_hash: String::new(),
            session_type: "cookie".to_string(),
        }
    }

    // Deterministic superseded-hash interleave: verify a proof, replace the
    // stored hash as a committed reset would, then the re-check must reject.
    // The in-flight race itself is not staged at the handler boundary.
    #[tokio::test]
    async fn password_proof_recheck_rejects_superseded_hash() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let password = fixture_password();
        let user_id = create_verified_user(&ctx, &password).await;

        let verified = verify_fresh_proof(
            &ctx.state,
            user_id,
            &FreshAuthProof::Password(password),
            "127.0.0.1",
        )
        .await
        .expect("verify current password");
        let VerifiedProof::Password(verified_hash) = verified else {
            panic!("password proof must carry the verified PHC");
        };

        ensure_password_proof_current(&ctx.state, user_id, &verified_hash)
            .await
            .expect("untouched hash stays current");

        let new_hash = hash_password(&fixture_password(), &ctx.state.config.auth).expect("hash");
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(user_id)
            .bind(new_hash)
            .execute(&ctx.pool)
            .await
            .expect("supersede credential");

        assert!(matches!(
            ensure_password_proof_current(&ctx.state, user_id, &verified_hash).await,
            Err(AppError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn totp_enroll_accepts_current_password_and_rejects_wrong() {
        let Some(ctx) = setup_db_context().await else {
            return;
        };
        let password = fixture_password();
        let user_id = create_verified_user(&ctx, &password).await;

        let resp = totp_enroll(
            State(ctx.state.clone()),
            auth_user(user_id),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(FreshProofRequest {
                password: Some(password),
                totp_code: None,
            })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = totp_enroll(
            State(ctx.state.clone()),
            auth_user(user_id),
            HeaderMap::new(),
            PeerAddr(None),
            Ok(Json(FreshProofRequest {
                password: Some("wrong-password".to_string()),
                totp_code: None,
            })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let err: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidCredentials);
    }
}

#[cfg(test)]
mod core_tests {
    use http::HeaderValue;

    use super::*;

    fn cookie_headers(reply: &HttpReply) -> Vec<&HeaderValue> {
        reply
            .headers
            .iter()
            .filter(|(name, _)| *name == header::SET_COOKIE)
            .map(|(_, value)| value)
            .collect()
    }

    #[test]
    fn fresh_proof_request_requires_exactly_one_non_blank_factor() {
        assert!(matches!(
            FreshProofRequest {
                password: Some("pw".into()),
                totp_code: None,
            }
            .into_proof(),
            Ok(FreshAuthProof::Password(_))
        ));
        assert!(matches!(
            FreshProofRequest {
                password: None,
                totp_code: Some("123456".into()),
            }
            .into_proof(),
            Ok(FreshAuthProof::TotpCode(_))
        ));
        for request in [
            FreshProofRequest {
                password: None,
                totp_code: None,
            },
            FreshProofRequest {
                password: Some(String::new()),
                totp_code: None,
            },
            FreshProofRequest {
                password: Some("pw".into()),
                totp_code: Some("123456".into()),
            },
        ] {
            let error = request.into_proof().unwrap_err();
            assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn challenge_rate_limit_errors_carry_retry_after_only_when_present() {
        let with_header = ChallengeRejection::RateLimited {
            dimension: "ip",
            rejection: RateLimitRejection::Lockout(7),
        }
        .into_op_error("203.0.113.9");
        assert_eq!(with_header.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(with_header.headers.len(), 1);
        assert_eq!(with_header.headers[0].0, header::RETRY_AFTER);
        assert_eq!(with_header.headers[0].1, HeaderValue::from_static("7"));

        let without_header = ChallengeRejection::RateLimited {
            dimension: "user",
            rejection: RateLimitRejection::CapacityExhausted,
        }
        .into_op_error("203.0.113.9");
        assert_eq!(without_header.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(without_header.headers.is_empty());
    }

    #[test]
    fn challenge_service_error_keeps_its_error_status() {
        let error = ChallengeRejection::Service(AppError::InvalidCredentials).into_op_error("ip");
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert!(error.headers.is_empty());
    }

    #[test]
    fn finish_challenge_reply_clears_cookie_on_terminal_success_and_401() {
        let session = SessionConfig::default();
        let expected = build_clear_totp_challenge_cookie(&session).unwrap();

        let success =
            finish_challenge_reply(Ok(HttpReply::empty(StatusCode::OK)), true, &session).unwrap();
        assert_eq!(cookie_headers(&success), vec![&expected]);

        let unauthorized = finish_challenge_reply(
            Err(OpError::from(AppError::InvalidCredentials)),
            true,
            &session,
        )
        .unwrap_err();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(unauthorized.headers.len(), 1);
        assert_eq!(unauthorized.headers[0].0, header::SET_COOKIE);
        assert_eq!(unauthorized.headers[0].1, expected);
    }

    #[test]
    fn finish_challenge_reply_keeps_cookie_for_retryable_and_body_token_paths() {
        let session = SessionConfig::default();
        for from_cookie in [true, false] {
            let error = finish_challenge_reply(
                Err(OpError::from(AppError::ValidationError(
                    "wrong code".into(),
                ))),
                from_cookie,
                &session,
            )
            .unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert!(error.headers.is_empty());
        }
        let success =
            finish_challenge_reply(Ok(HttpReply::empty(StatusCode::OK)), false, &session).unwrap();
        assert!(success.headers.is_empty());
    }

    #[test]
    fn finish_challenge_reply_reports_cookie_build_failure() {
        let session = SessionConfig {
            cookie_domain: Some("bad\nvalue".into()),
            ..SessionConfig::default()
        };
        let error = finish_challenge_reply(Ok(HttpReply::empty(StatusCode::OK)), true, &session)
            .unwrap_err();
        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
