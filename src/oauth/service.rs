use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use crate::config::Config;
use crate::db::SharedStateStore;
use crate::db::models::{
    OAUTH_UNUSABLE_PASSWORD_HASH, OAuthAccount, Session, User, is_unusable_password_hash,
};
use crate::db::{DatabaseStore, StoreTx};
use crate::error::AppError;
use crate::oauth::pkce::generate_pkce;
use crate::oauth::provider::{
    OAuthProvider, SUPPORTED_PROVIDERS, UserInfo, build_oauth_http_client, create_provider,
};
use crate::oauth::state::{OAuthStateManager, OAuthStatePayload};
use crate::session::SessionService;
use crate::totp::service::TotpService;

/// Result envelope returned by [`OAuthService::handle_callback_extended`].
#[derive(Clone)]
pub struct OAuthCallbackResult {
    pub session: Session,
    pub raw_token: String,
    pub user: User,
    pub redirect_url: String,
    pub clear_cookie_header: String,
    pub is_linked: bool,
    pub is_created: bool,
}

// Manual `Debug`: `raw_token` is a live session bearer token.
impl std::fmt::Debug for OAuthCallbackResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCallbackResult")
            .field("session", &self.session)
            .field("raw_token", &"[REDACTED]")
            .field("user", &self.user)
            .field("redirect_url", &self.redirect_url)
            .field("clear_cookie_header", &self.clear_cookie_header)
            .field("is_linked", &self.is_linked)
            .field("is_created", &self.is_created)
            .finish()
    }
}

/// Outcome of processing an OAuth callback, distinguishing between standard login and account linking.
///
/// Non-exhaustive: embedders consume this from their own HTTP layer, so a new outcome
/// (the second-factor challenge, for one) must not break an exhaustive `match`.
#[non_exhaustive]
#[derive(Clone)]
pub enum OAuthCallbackOutcome {
    Login(OAuthCallbackResult),
    /// Second factor outstanding: no session was issued. The challenge token is the same
    /// intermediate token the password path mints and `/auth/totp/*` redeems.
    /// Never place `challenge_token` in a URL (Location, query, or fragment):
    /// browser delivery uses a short-lived `HttpOnly` cookie instead.
    TwoFactorRequired {
        challenge_token: String,
        redirect_url: String,
        clear_cookie_header: String,
    },
    Linked {
        user: User,
        account: OAuthAccount,
        redirect_url: String,
        clear_cookie_header: String,
    },
}

// Manual `Debug`: `challenge_token` is a live half-authenticated credential that a session
// can be minted from, so it must never reach a log line or a panic message.
impl std::fmt::Debug for OAuthCallbackOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login(result) => f.debug_tuple("Login").field(result).finish(),
            Self::TwoFactorRequired {
                redirect_url,
                clear_cookie_header,
                ..
            } => f
                .debug_struct("TwoFactorRequired")
                .field("challenge_token", &"[REDACTED]")
                .field("redirect_url", redirect_url)
                .field("clear_cookie_header", clear_cookie_header)
                .finish(),
            Self::Linked {
                user,
                account,
                redirect_url,
                clear_cookie_header,
            } => f
                .debug_struct("Linked")
                .field("user", user)
                .field("account", account)
                .field("redirect_url", redirect_url)
                .field("clear_cookie_header", clear_cookie_header)
                .finish(),
        }
    }
}

/// Per-request transport metadata for a callback.
struct CallbackContext<'a> {
    provider_id: &'a str,
    session_type: &'a str,
    ip: Option<&'a str>,
    user_agent: Option<&'a str>,
}

/// Outcome of the transactional link write: a fresh row, a pre-existing row
/// owned by the same user, or a unique race requiring a post-rollback read.
#[derive(Debug)]
enum LinkWrite {
    Created { user: User, account: OAuthAccount },
    Existing { user: User, account: OAuthAccount },
    UniqueRace,
}

/// Converged identity: the local user plus its linked provider account.
struct LinkResult {
    user: User,
    account: OAuthAccount,
    is_linked: bool,
    is_created: bool,
}

/// Facebook publishes no email-verification assertion: its identity is
/// trusted, its email never is.
const FACEBOOK_PROVIDER_ID: &str = "facebook";

fn is_facebook(provider_id: &str) -> bool {
    provider_id == FACEBOOK_PROVIDER_ID
}

/// Providers that publish no `email_verified` assertion, so an identity linked
/// from their profile rests on an unverified email claim.
pub(crate) fn is_untrusted_email_provider(provider_id: &str) -> bool {
    is_facebook(provider_id)
}

/// Service managing OAuth identity delegation, account linking, and pre-hijacking defense.
#[derive(Clone)]
pub struct OAuthService {
    store: Arc<dyn DatabaseStore>,
    providers: HashMap<String, Arc<dyn OAuthProvider>>,
    state_mgr: OAuthStateManager,
    session_service: Arc<SessionService>,
    totp_service: Arc<TotpService>,
    config: Arc<Config>,
}

impl std::fmt::Debug for OAuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthService")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .field("state_mgr", &self.state_mgr)
            .field("config", &self.config)
            .finish()
    }
}

/// Transaction boundary: each write helper commits only after all of its
/// fallible reads, so it never reports an `Err` for a change it already
/// committed.
///
/// Login is deliberately not atomic across session issuance: `handle_login`
/// commits the user and identity rows via `converge_link` before issuing
/// a session, so a failed session creation leaves a verified user and its link
/// behind without a session. The state token is already consumed, so recovery is
/// a fresh authorize round-trip, which converges on the existing identity.
impl OAuthService {
    /// Constructs a new OAuth service instance with active providers instantiated
    /// from application configuration.
    ///
    /// `totp_service` is required: the login path gates session issuance on an enabled
    /// second factor, so a service built without it could not enforce that gate.
    /// Callers upgrading from a three-argument form must pass one built from the same
    /// store and [`Config`].
    ///
    /// `shared_state_store` backs OAuth state validation (async, single-use)
    /// across replicas; there is no in-memory fallback.
    pub fn new(
        store: Arc<dyn DatabaseStore>,
        config: Arc<Config>,
        session_service: Arc<SessionService>,
        totp_service: Arc<TotpService>,
        shared_state_store: Arc<dyn SharedStateStore>,
    ) -> Result<Self, AppError> {
        let mut http_client: Option<reqwest::Client> = None;
        let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();

        for id in SUPPORTED_PROVIDERS {
            if let Some(cfg) = config.oauth.providers.get(*id)
                && cfg.enabled
            {
                let client = match &http_client {
                    Some(c) => c.clone(),
                    None => {
                        let c = build_oauth_http_client()?;
                        http_client = Some(c.clone());
                        c
                    }
                };
                let provider = create_provider(id, cfg, client)?;
                providers.insert((*id).to_string(), provider);
            }
        }

        let state_mgr = OAuthStateManager::new(
            &config.oauth,
            config.session.cookie_secure,
            shared_state_store,
        );

        Ok(Self {
            store,
            providers,
            state_mgr,
            session_service,
            totp_service,
            config,
        })
    }

    /// Constructs a service with custom/mock providers for testing.
    ///
    /// Takes the same required `totp_service` as [`Self::new`], and the same
    /// required `shared_state_store` backing OAuth state validation.
    pub fn with_providers(
        store: Arc<dyn DatabaseStore>,
        config: Arc<Config>,
        session_service: Arc<SessionService>,
        totp_service: Arc<TotpService>,
        providers: HashMap<String, Arc<dyn OAuthProvider>>,
        shared_state_store: Arc<dyn SharedStateStore>,
    ) -> Self {
        let state_mgr = OAuthStateManager::new(
            &config.oauth,
            config.session.cookie_secure,
            shared_state_store,
        );
        Self {
            store,
            providers,
            state_mgr,
            session_service,
            totp_service,
            config,
        }
    }

    /// Constructs a service with explicit state manager.
    ///
    /// Takes the same required `totp_service` as [`Self::new`].
    pub fn new_with_manager(
        store: Arc<dyn DatabaseStore>,
        providers: HashMap<String, Arc<dyn OAuthProvider>>,
        state_mgr: OAuthStateManager,
        session_service: Arc<SessionService>,
        totp_service: Arc<TotpService>,
        config: Arc<Config>,
    ) -> Self {
        Self {
            store,
            providers,
            state_mgr,
            session_service,
            totp_service,
            config,
        }
    }

    /// Retrieves an active OAuth provider by canonical identifier.
    pub fn provider(&self, provider_id: &str) -> Result<Arc<dyn OAuthProvider>, AppError> {
        if !SUPPORTED_PROVIDERS.contains(&provider_id) {
            return Err(AppError::OAuthProviderNotFound);
        }
        self.providers
            .get(provider_id)
            .cloned()
            .ok_or(AppError::OAuthProviderNotFound)
    }

    /// Generates PKCE challenge and signed state cookie, returning `(auth_url, set_cookie_header)`.
    pub fn get_authorization_url(
        &self,
        provider_id: &str,
        redirect_url: Option<String>,
    ) -> Result<(String, String), AppError> {
        let provider = self.provider(provider_id)?;
        let pkce = generate_pkce()?;
        let (state_token, set_cookie_str) =
            self.state_mgr
                .create_state(provider_id, &pkce.verifier, redirect_url)?;
        let auth_url = provider.auth_url(&state_token, &pkce.challenge);

        tracing::info!(event = "oauth_initiate", provider = provider_id,);

        Ok((auth_url, set_cookie_str))
    }

    /// Alias for [`Self::get_authorization_url`].
    pub fn initiate_flow(
        &self,
        provider_id: &str,
        redirect_url: Option<String>,
    ) -> Result<(String, String), AppError> {
        self.get_authorization_url(provider_id, redirect_url)
    }

    /// Initiates an authenticated account linking flow, embedding user_id in the signed state.
    pub fn initiate_link_flow(
        &self,
        provider_id: &str,
        user_id: Uuid,
        redirect_url: Option<String>,
        session_hash: Option<String>,
    ) -> Result<(String, String), AppError> {
        let provider = self.provider(provider_id)?;
        let pkce = generate_pkce()?;
        let (state_token, set_cookie_str) = self.state_mgr.create_state_with_user(
            provider_id,
            &pkce.verifier,
            redirect_url,
            Some(user_id),
            session_hash,
        )?;
        let auth_url = provider.auth_url(&state_token, &pkce.challenge);

        tracing::info!(
            event = "oauth_initiate_link",
            provider = provider_id,
            user_id = %user_id,
        );

        Ok((auth_url, set_cookie_str))
    }

    /// Returns a `Set-Cookie` header value to clear the OAuth state cookie (`Max-Age=0`).
    #[must_use]
    pub fn clear_state_cookie(&self) -> String {
        self.state_mgr.build_clear_cookie()
    }

    /// Returns a `Set-Cookie` header value to clear the OAuth state cookie for a specific provider.
    #[must_use]
    pub fn clear_state_cookie_for_provider(&self, provider_id: &str) -> String {
        self.state_mgr.build_clear_cookie_for_provider(provider_id)
    }

    /// Exposes a reference to the internal [`OAuthStateManager`].
    #[must_use]
    pub fn state_mgr(&self) -> &OAuthStateManager {
        &self.state_mgr
    }

    /// Handles an incoming OAuth callback returning the full [`OAuthCallbackOutcome`].
    ///
    /// The seven-argument signature is a frozen cross-module contract with
    /// `handler/oauth.rs`; the body itself is split into focused steps.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_callback_extended(
        &self,
        provider_id: &str,
        code: &str,
        state_param: &str,
        cookie_header: Option<&str>,
        session_type: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<OAuthCallbackOutcome, AppError> {
        let ctx = CallbackContext {
            provider_id,
            session_type,
            ip,
            user_agent,
        };
        let clear_cookie_header = self.state_mgr.build_clear_cookie_for_provider(provider_id);

        let payload = self
            .validate_callback_state(&ctx, code, state_param, cookie_header)
            .await?;
        let user_info = self
            .exchange_and_fetch(&ctx, code, &payload.code_verifier)
            .await?;
        let user_info = self.verified_email_gate(&ctx, user_info)?;

        if let Some(link_user_id) = payload.user_id {
            return self
                .handle_link_intent(&ctx, link_user_id, payload, &user_info, clear_cookie_header)
                .await;
        }
        self.handle_login(&ctx, payload, &user_info, clear_cookie_header)
            .await
    }

    /// Validates the signed state against its cookie and rejects empty codes.
    async fn validate_callback_state(
        &self,
        ctx: &CallbackContext<'_>,
        code: &str,
        state_param: &str,
        cookie_header: Option<&str>,
    ) -> Result<OAuthStatePayload, AppError> {
        let cookie_header = match cookie_header {
            Some(header) if !header.trim().is_empty() => header,
            _ => {
                self.log_callback_failure(ctx.provider_id, "state_missing");
                return Err(AppError::OAuthStateInvalid);
            }
        };

        let payload = match self
            .state_mgr
            .validate(cookie_header, state_param, ctx.provider_id)
            .await
        {
            Ok(payload) => payload,
            Err(e) => {
                self.log_callback_failure(ctx.provider_id, "state_invalid");
                return Err(e);
            }
        };

        if code.trim().is_empty() {
            self.log_callback_failure(ctx.provider_id, "code_invalid");
            return Err(AppError::OAuthCodeInvalid);
        }

        Ok(payload)
    }

    /// Exchanges the authorization code and fetches the provider profile.
    async fn exchange_and_fetch(
        &self,
        ctx: &CallbackContext<'_>,
        code: &str,
        code_verifier: &str,
    ) -> Result<UserInfo, AppError> {
        let provider = match self.provider(ctx.provider_id) {
            Ok(provider) => provider,
            Err(e) => {
                self.log_callback_failure(ctx.provider_id, "provider_not_found");
                return Err(e);
            }
        };

        let tokens = match provider.exchange_code(code, code_verifier).await {
            Ok(tokens) => tokens,
            Err(e) => {
                self.log_callback_failure(ctx.provider_id, "exchange_failed");
                return Err(e);
            }
        };

        match provider.get_user_info(&tokens).await {
            Ok(user_info) => Ok(user_info),
            Err(e) => {
                self.log_callback_failure(ctx.provider_id, "userinfo_failed");
                Err(e)
            }
        }
    }

    /// PRE-HIJACKING GUARD 1 (OWASP ASVS 5.0 L1): the provider must have
    /// verified the email before any database read, and the normalized address
    /// must be non-empty. Facebook is the exception: it publishes no
    /// `email_verified` assertion, so only that assertion is waived for
    /// Facebook; a missing or blank email is still rejected, and no email-based
    /// trust step may follow.
    fn verified_email_gate(
        &self,
        ctx: &CallbackContext<'_>,
        mut user_info: UserInfo,
    ) -> Result<UserInfo, AppError> {
        let Some(ref raw_email) = user_info.email else {
            self.log_callback_failure(ctx.provider_id, "email_required");
            return Err(AppError::OAuthEmailRequired);
        };

        let normalized = crate::auth::service::normalize_email(raw_email);
        if normalized.is_empty() {
            self.log_callback_failure(ctx.provider_id, "email_required");
            return Err(AppError::OAuthEmailRequired);
        }

        if !user_info.email_verified && !is_facebook(ctx.provider_id) {
            self.log_callback_failure(ctx.provider_id, "email_unverified");
            return Err(AppError::OAuthEmailUnverified);
        }

        user_info.email = Some(normalized);

        Ok(user_info)
    }

    /// Applies a link intent: the user fence, session check, and identity
    /// insert share one transaction, so a revocation commits either before
    /// the check (link rejected) or after the insert (link stands). The
    /// user fence (row lock on Postgres/MySQL, shared user-doc `$inc` on
    /// Mongo) is taken first, matching the revoke path's lock order. All
    /// reads stay pre-commit: no `Err` after write.
    async fn handle_link_intent(
        &self,
        ctx: &CallbackContext<'_>,
        link_user_id: Uuid,
        payload: OAuthStatePayload,
        user_info: &UserInfo,
        clear_cookie_header: String,
    ) -> Result<OAuthCallbackOutcome, AppError> {
        let provider_id = ctx.provider_id;
        let store = self.store.clone();
        let session_hash = payload.session_hash.clone();
        let redirect_url_owned = payload.redirect_url.clone();
        let provider_user_id = user_info.provider_user_id.clone();
        let info_email = user_info.email.clone();

        // Whole body retries on transient write conflict: the retry
        // rechecks `session_is_live`, so a revocation that committed in
        // between fails closed with `OAuthStateInvalid`.
        enum LinkOutcome {
            Linked(User, OAuthAccount, String),
            UniqueRace(User, String),
        }
        let outcome = crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let session_hash = session_hash.clone();
            let redirect_url_owned = redirect_url_owned.clone();
            let provider_user_id = provider_user_id.clone();
            let info_email = info_email.clone();
            async move {
                let this = self;
                let mut tx = store.begin().await?;

                // Fence the user first (user -> session lock order): revoke
                // fences the same user before deleting the session, so the
                // two transactions serialize on the user row/doc. On retry
                // after a committed revocation this succeeds on the new
                // version and the session check below fails closed.
                if tx
                    .users()
                    .get_password_hash_locked(link_user_id)
                    .await?
                    .is_none()
                {
                    let _ = tx.rollback().await;
                    return Err(AppError::OAuthStateInvalid);
                }

                // The initiating session must still be live. A logout, revoke-all, or
                // account deletion in flight blocks the link; the user fence above
                // serializes this check with revocation. Fail closed pre-commit.
                let session_live = this
                    .session_is_live(&mut *tx, link_user_id, session_hash.as_deref())
                    .await?;
                if !session_live {
                    let _ = tx.rollback().await;
                    this.log_callback_failure(provider_id, "link_session_revoked");
                    return Err(AppError::OAuthStateInvalid);
                }

                // The session gate above covers a deleted account (sessions cascade), so
                // this is the same contract error rather than a server fault.
                let user = tx
                    .users()
                    .get_user_by_id(link_user_id)
                    .await?
                    .ok_or(AppError::OAuthStateInvalid)?;

                let redirect_url = redirect_url_owned.unwrap_or_else(|| "/".to_string());

                let email = info_email.as_deref().ok_or(AppError::OAuthEmailRequired)?;

                let write = match Self::link_identity_in_tx(
                    &mut *tx,
                    link_user_id,
                    provider_id,
                    email,
                    &provider_user_id,
                )
                .await
                {
                    Ok(write) => write,
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(e);
                    }
                };

                let account = match write {
                    LinkWrite::Created { account, .. } | LinkWrite::Existing { account, .. } => {
                        account
                    }
                    LinkWrite::UniqueRace => {
                        let _ = tx.rollback().await;
                        return Ok(LinkOutcome::UniqueRace(user, redirect_url));
                    }
                };

                tx.commit().await?;

                Ok(LinkOutcome::Linked(user, account, redirect_url))
            }
        })
        .await?;

        match outcome {
            LinkOutcome::Linked(user, account, redirect_url) => Ok(OAuthCallbackOutcome::Linked {
                user,
                account,
                redirect_url,
                clear_cookie_header,
            }),
            LinkOutcome::UniqueRace(user, redirect_url) => self
                .resolve_link_race(link_user_id, provider_id, &provider_user_id)
                .await
                .map(|account| OAuthCallbackOutcome::Linked {
                    user,
                    account,
                    redirect_url,
                    clear_cookie_header,
                }),
        }
    }

    /// Resolves or provisions the local user for a login callback and issues a session.
    async fn handle_login(
        &self,
        ctx: &CallbackContext<'_>,
        payload: OAuthStatePayload,
        user_info: &UserInfo,
        clear_cookie_header: String,
    ) -> Result<OAuthCallbackOutcome, AppError> {
        let email = user_info
            .email
            .as_deref()
            .ok_or(AppError::OAuthEmailRequired)?;

        let link = self
            .converge_link(None, ctx.provider_id, email, &user_info.provider_user_id)
            .await?;
        let user = link.user;

        if link.is_linked {
            tracing::info!(
                event = "oauth_account_linked",
                provider = ctx.provider_id,
                user_id = %user.id,
            );
        }
        if link.is_created {
            tracing::info!(
                event = "oauth_user_created",
                provider = ctx.provider_id,
                user_id = %user.id,
                email = %user.email,
            );
        }

        // Read the destination once, above the second-factor gate: the challenge outcome has
        // to carry it too, otherwise the browser has nowhere to land.
        let redirect_url = payload.redirect_url.unwrap_or_else(|| "/".to_string());

        // Second factor gate: an enabled factor blocks session issuance on every login
        // path, not only the password one. The gate read and the session insert share one
        // transaction, so an activation that lands after the read waits for this commit
        // instead of slipping between the decision and the insert. This is the same shape
        // as `handler::auth::issue_session_after_gate`. Fail closed — a gate read error
        // aborts the login. The gate transaction retries whole on transient write
        // conflict (a retry re-reads the factor); `converge_link` above stays outside.
        enum GateOutcome {
            Enabled,
            Session(Session, String),
        }
        let gate_user_id = user.id;
        let outcome = crate::db::with_write_conflict_retry(|| {
            let store = self.session_service.store().clone();
            let session_service = self.session_service.clone();
            async move {
                let mut transaction = store.begin().await?;
                let enabled = match transaction
                    .totp()
                    .is_totp_enabled_locked(gate_user_id)
                    .await
                {
                    Ok(enabled) => enabled,
                    Err(error) => {
                        let _ = transaction.rollback().await;
                        return Err(error);
                    }
                };

                // Mailbox proof on a previously unverified account unlinks
                // untrusted-provider identities under this same user fence.
                // Re-check after taking the fence so an in-flight login that
                // read the link before that commit cannot mint a session or
                // challenge after the identity was unlinked or re-owned by
                // another account.
                if is_facebook(ctx.provider_id) {
                    match transaction
                        .users()
                        .get_email_verified_locked(gate_user_id)
                        .await
                    {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let _ = transaction.rollback().await;
                            return Err(AppError::SessionInvalid);
                        }
                        Err(error) => {
                            let _ = transaction.rollback().await;
                            return Err(error);
                        }
                    }
                    let still_linked = match transaction
                        .oauth()
                        .get_account(ctx.provider_id, &user_info.provider_user_id)
                        .await
                    {
                        Ok(Some(account)) => account.user_id == gate_user_id,
                        Ok(None) => false,
                        Err(error) => {
                            let _ = transaction.rollback().await;
                            return Err(error);
                        }
                    };
                    if !still_linked {
                        tracing::info!(
                            event = "oauth_callback_failure",
                            provider = ctx.provider_id,
                            reason = "login_identity_unlinked",
                        );
                        let _ = transaction.rollback().await;
                        return Err(AppError::OAuthStateInvalid);
                    }
                }

                if enabled {
                    let _ = transaction.rollback().await;
                    return Ok(GateOutcome::Enabled);
                }

                let created = match session_service
                    .create_session_in(&mut *transaction, gate_user_id, None, ctx.session_type)
                    .await
                {
                    Ok(created) => created,
                    Err(error) => {
                        let _ = transaction.rollback().await;
                        return Err(error);
                    }
                };
                transaction.commit().await?;

                Ok(GateOutcome::Session(created.0, created.1))
            }
        })
        .await?;

        let (session, raw_token) = match outcome {
            GateOutcome::Enabled => {
                // Minting can only fail on infrastructure (its INSERT), never on user input.
                // Report it as unavailable — the class `handler::auth` uses for the same
                // failure — instead of letting a `Database` error surface as a 500.
                let challenge_token = match self
                    .totp_service
                    .generate_two_factor_token(user.id, &user.password_hash)
                    .await
                {
                    Ok(token) => token,
                    Err(error) => {
                        // `AppError`'s variants display a fixed summary, so the SQLx cause is only
                        // reachable through the source chain; without it this line cannot diagnose
                        // a real mint failure.
                        let cause = std::error::Error::source(&error);
                        tracing::error!(
                            error = %error,
                            cause = ?cause,
                            user_id = %user.id,
                            provider = ctx.provider_id,
                            "oauth callback refused: second-factor challenge could not be minted"
                        );
                        return Err(AppError::TwoFactorUnavailable);
                    }
                };
                tracing::info!(
                    target: "security_event",
                    event = "two_factor_challenge_issued",
                    provider = ctx.provider_id,
                    user_id = %user.id,
                    ip = ?ctx.ip,
                );
                return Ok(OAuthCallbackOutcome::TwoFactorRequired {
                    challenge_token,
                    redirect_url,
                    clear_cookie_header,
                });
            }
            GateOutcome::Session(session, raw_token) => (session, raw_token),
        };

        // `create_session_in` leaves logging to its caller; keep the standalone path's
        // `session_created` event on this one.
        tracing::info!(
            event = "session_created",
            user_id = %user.id,
            session_type = ctx.session_type,
            ip = ctx.ip.unwrap_or("unknown"),
            user_agent = ctx.user_agent.unwrap_or("unknown"),
        );

        // `session_id_hash` is a SHA-256 of a 256-bit token, never the token: a correlator,
        // not a credential. Every authentication event carries it; lifecycle events do not.
        tracing::info!(
            event = "oauth_callback_success",
            provider = ctx.provider_id,
            user_id = %user.id,
            session_id_hash = %session.token_hash,
        );

        Ok(OAuthCallbackOutcome::Login(OAuthCallbackResult {
            session,
            raw_token,
            user,
            redirect_url,
            clear_cookie_header,
            is_linked: link.is_linked,
            is_created: link.is_created,
        }))
    }

    fn log_callback_failure(&self, provider_id: &str, reason: &str) {
        tracing::info!(
            event = "oauth_callback_failure",
            provider = provider_id,
            reason = reason,
        );
    }

    /// Converges an external identity with a local account.
    ///
    /// `user_id = Some` is a link intent: the authenticated user must exist,
    /// be verified, and own the identity — another owner is a conflict.
    /// `user_id = None` is the login path, which resolves or provisions the
    /// user by email and trusts the unique-constraint winner. That asymmetry
    /// is deliberate: a login must never turn into a link conflict.
    async fn converge_link(
        &self,
        user_id: Option<Uuid>,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        match user_id {
            Some(user_id) => {
                self.converge_authenticated_link(user_id, provider_id, email, provider_user_id)
                    .await
            }
            None => {
                self.converge_login(provider_id, email, provider_user_id)
                    .await
            }
        }
    }

    /// Links an identity to a known authenticated user under the cross-user check.
    async fn converge_authenticated_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        let mut tx = self.store.begin().await?;

        let write = match Self::link_identity_in_tx(
            &mut *tx,
            user_id,
            provider_id,
            email,
            provider_user_id,
        )
        .await
        {
            Ok(write) => write,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };

        match write {
            LinkWrite::Created { user, account } => {
                tx.commit().await?;

                tracing::info!(
                    event = "oauth_account_linked",
                    provider = provider_id,
                    user_id = %user_id,
                );

                Ok(LinkResult {
                    user,
                    account,
                    is_linked: true,
                    is_created: false,
                })
            }
            LinkWrite::Existing { user, account } => {
                // Read-only fast path: nothing was written.
                let _ = tx.rollback().await;
                Ok(LinkResult {
                    user,
                    account,
                    is_linked: false,
                    is_created: false,
                })
            }
            LinkWrite::UniqueRace => {
                let _ = tx.rollback().await;
                let account = self
                    .resolve_link_race(user_id, provider_id, provider_user_id)
                    .await?;
                let user = self
                    .store
                    .users()
                    .get_user_by_id(user_id)
                    .await?
                    .ok_or(AppError::NotFound)?;
                Ok(LinkResult {
                    user,
                    account,
                    is_linked: true,
                    is_created: false,
                })
            }
        }
    }

    /// Resolves the login path: existing identity, verified local user, or provisioning.
    async fn converge_login(
        &self,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        let email = crate::auth::service::normalize_email(email);

        // Case A: identity already linked to a user.
        if let Some(link) = self
            .store
            .oauth()
            .get_account(provider_id, provider_user_id)
            .await?
        {
            let user = self
                .store
                .users()
                .get_user_by_id(link.user_id)
                .await?
                .ok_or(AppError::NotFound)?;
            return Ok(LinkResult {
                user,
                account: link,
                is_linked: false,
                is_created: false,
            });
        }

        // Case B: a local account with the normalized email already exists.
        // Facebook never attaches here; `attach_link` rejects the collision.
        if let Some(user) = self.store.users().get_user_by_email(&email).await? {
            return self
                .attach_link(user, provider_id, &email, provider_user_id)
                .await;
        }

        // Case C: provision a new user and its first link atomically. The
        // user is marked verified unless the provider is Facebook.
        self.provision_user_with_link(provider_id, &email, provider_user_id)
            .await
    }

    /// Inserts a link for a resolved user and converges on a unique race.
    async fn attach_link(
        &self,
        user: User,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        // Facebook's email is never trusted, so an email collision alone
        // never attaches its identity — to a verified or unverified account.
        // If the exact provider identity is already linked (concurrent
        // same-identity login race), converge on that existing winner.
        if is_facebook(provider_id) {
            return match self.relink_winner(provider_id, provider_user_id).await {
                Ok(winner) => Ok(winner),
                Err(AppError::NotFound) => {
                    tracing::warn!(
                        event = "oauth_facebook_email_collision_rejected",
                        email = %email,
                        provider = provider_id,
                        "rejected linking Facebook identity by email collision"
                    );
                    Err(AppError::OAuthAccountLinkConflict)
                }
                Err(e) => Err(e),
            };
        }

        // PRE-HIJACKING COLLISION GUARD 2 (OWASP ASVS 5.0 L1):
        // Never link a federated identity onto an unverified local account.
        if !user.email_verified {
            tracing::warn!(
                event = "oauth_pre_hijack_prevented",
                email = %email,
                provider = provider_id,
                "rejected linking to unverified local account"
            );
            return Err(AppError::OAuthAccountLinkConflict);
        }

        match self
            .store
            .oauth()
            .link_account(user.id, provider_id, provider_user_id, email)
            .await
        {
            Ok(account) => Ok(LinkResult {
                user,
                account,
                is_linked: true,
                is_created: false,
            }),
            Err(AppError::OAuthAccountLinkConflict) => {
                let winner = match self.relink_winner(provider_id, provider_user_id).await {
                    Ok(winner) => winner,
                    Err(AppError::NotFound) => {
                        tracing::warn!(
                            event = "oauth_login_identity_conflict",
                            provider = provider_id,
                            provider_user_id = provider_user_id,
                            resolved_user_id = %user.id,
                            "login identity conflicts with an existing link for this provider"
                        );
                        return Err(AppError::InvalidCredentials);
                    }
                    Err(e) => return Err(e),
                };
                if winner.user.id != user.id {
                    tracing::warn!(
                        event = "oauth_login_identity_adopted",
                        provider = provider_id,
                        provider_user_id = provider_user_id,
                        resolved_user_id = %user.id,
                        winner_user_id = %winner.user.id,
                        "login adopted an identity already owned by another account"
                    );
                }
                Ok(winner)
            }
            Err(e) => Err(e),
        }
    }

    /// Reads the identity row that won a concurrent insert. The login path
    /// trusts the winner regardless of owner (see [`Self::converge_link`]).
    async fn relink_winner(
        &self,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        let link = self
            .store
            .oauth()
            .get_account(provider_id, provider_user_id)
            .await?
            .ok_or(AppError::NotFound)?;
        let user = self
            .store
            .users()
            .get_user_by_id(link.user_id)
            .await?
            .ok_or(AppError::NotFound)?;

        Ok(LinkResult {
            user,
            account: link,
            is_linked: false,
            is_created: false,
        })
    }

    /// Provisions a new OAuth user and its first identity in one transaction,
    /// marking the local user verified unless the provider's email is untrusted.
    async fn provision_user_with_link(
        &self,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        let mut tx = self.store.begin().await?;

        let mut user = match tx
            .users()
            .create_user(email, OAUTH_UNUSABLE_PASSWORD_HASH)
            .await
        {
            Ok(user) => user,
            Err(AppError::EmailAlreadyExists) => {
                let _ = tx.rollback().await;
                return self
                    .attach_link_to_raced_user(provider_id, email, provider_user_id)
                    .await;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };

        if !is_facebook(provider_id) {
            if let Err(e) = tx.users().set_email_verified(user.id, true).await {
                let _ = tx.rollback().await;
                return Err(e);
            }
            user.email_verified = true;
        }

        let account = match tx
            .oauth()
            .link_account(user.id, provider_id, provider_user_id, email)
            .await
        {
            Ok(account) => account,
            Err(AppError::OAuthAccountLinkConflict) => {
                let _ = tx.rollback().await;
                return self.relink_winner(provider_id, provider_user_id).await;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };

        tx.commit().await?;

        Ok(LinkResult {
            user,
            account,
            is_linked: true,
            is_created: true,
        })
    }

    /// Converges after losing a concurrent user creation race.
    async fn attach_link_to_raced_user(
        &self,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkResult, AppError> {
        let user = self
            .store
            .users()
            .get_user_by_email(email)
            .await?
            .ok_or(AppError::NotFound)?;
        self.attach_link(user, provider_id, email, provider_user_id)
            .await
    }

    /// Attaches an external identity to an existing local user.
    pub async fn link_identity_to_user(
        &self,
        user_id: Uuid,
        provider_id: &str,
        user_info: &UserInfo,
    ) -> Result<OAuthAccount, AppError> {
        let Some(ref raw_email) = user_info.email else {
            return Err(AppError::OAuthEmailRequired);
        };

        let email = crate::auth::service::normalize_email(raw_email);
        if email.is_empty() {
            return Err(AppError::OAuthEmailRequired);
        }

        if !user_info.email_verified && !is_facebook(provider_id) {
            return Err(AppError::OAuthEmailUnverified);
        }

        let link = self
            .converge_link(
                Some(user_id),
                provider_id,
                &email,
                &user_info.provider_user_id,
            )
            .await?;

        Ok(link.account)
    }

    /// Runs the link read-check-insert sequence inside the caller's transaction.
    /// On `UniqueRace` the caller's transaction is aborted: roll it back and
    /// resolve via [`Self::resolve_link_race`].
    async fn link_identity_in_tx(
        tx: &mut dyn StoreTx,
        user_id: Uuid,
        provider_id: &str,
        email: &str,
        provider_user_id: &str,
    ) -> Result<LinkWrite, AppError> {
        let user = tx
            .users()
            .get_user_by_id(user_id)
            .await?
            .ok_or(AppError::NotFound)?;
        if !user.email_verified {
            return Err(AppError::OAuthAccountLinkConflict);
        }

        if let Some(link) = tx
            .oauth()
            .get_account(provider_id, provider_user_id)
            .await?
        {
            if link.user_id != user_id {
                return Err(AppError::OAuthAccountLinkConflict);
            }
            return Ok(LinkWrite::Existing {
                user,
                account: link,
            });
        }

        match tx
            .oauth()
            .link_account(user_id, provider_id, provider_user_id, email)
            .await
        {
            Ok(account) => Ok(LinkWrite::Created { user, account }),
            Err(AppError::OAuthAccountLinkConflict) => Ok(LinkWrite::UniqueRace),
            Err(e) => Err(e),
        }
    }

    /// Post-rollback read for a link lost to a concurrent unique insert: the
    /// winner's row decides, same-user wins, cross-user conflicts.
    async fn resolve_link_race(
        &self,
        user_id: Uuid,
        provider_id: &str,
        provider_user_id: &str,
    ) -> Result<OAuthAccount, AppError> {
        let link = self
            .store
            .oauth()
            .get_account(provider_id, provider_user_id)
            .await?;

        if let Some(link) = link
            && link.user_id == user_id
        {
            return Ok(link);
        }
        Err(AppError::OAuthAccountLinkConflict)
    }

    /// Links an additional OAuth identity and returns the created or existing [`OAuthAccount`].
    pub async fn link_account_identity(
        &self,
        user_id: Uuid,
        provider_id: &str,
        code: &str,
        state_param: &str,
        cookie_header: Option<&str>,
    ) -> Result<OAuthAccount, AppError> {
        let cookie_header = cookie_header.ok_or(AppError::OAuthStateInvalid)?;
        let payload = self
            .state_mgr
            .validate(cookie_header, state_param, provider_id)
            .await?;

        if let Some(state_uid) = payload.user_id
            && state_uid != user_id
        {
            return Err(AppError::OAuthStateInvalid);
        }

        if code.trim().is_empty() {
            return Err(AppError::OAuthCodeInvalid);
        }

        let provider = self.provider(provider_id)?;
        let tokens = provider.exchange_code(code, &payload.code_verifier).await?;
        let user_info = provider.get_user_info(&tokens).await?;

        self.link_identity_to_user(user_id, provider_id, &user_info)
            .await
    }

    /// Unlinks an external provider, preventing account lockout if no usable password remains.
    pub async fn unlink_account(&self, user_id: Uuid, provider_id: &str) -> Result<(), AppError> {
        let store = self.store.clone();
        let provider_id_owned = provider_id.to_owned();
        crate::db::with_write_conflict_retry(|| {
            let store = store.clone();
            let provider_id = provider_id_owned.clone();
            async move {
                let this = self;
                let mut tx = store.begin().await?;

                // Purge pending challenges before the users lock: their snapshot is the live
                // `password_hash`, which unlink never changes, so a challenge minted through
                // this provider would otherwise stay redeemable. Challenges-first mirrors
                // `reset_password` and the redemption lock order, and a rejection below rolls
                // back, so the purge only commits with the link delete.
                tx.totp().delete_two_factor_tokens_for_user(user_id).await?;

                // Acquire exclusive row lock on user record to serialize concurrent unlinking.
                let password_hash = tx
                    .users()
                    .get_password_hash_locked(user_id)
                    .await?
                    .ok_or(AppError::NotFound)?;

                let accounts = tx.oauth().list_accounts_for_user(user_id).await?;

                if !accounts
                    .iter()
                    .any(|account| account.provider_id == provider_id)
                {
                    let _ = tx.rollback().await;
                    return Err(AppError::NotFound);
                }

                if this.remaining_auth_methods(&accounts, &provider_id, &password_hash) == 0 {
                    let _ = tx.rollback().await;
                    return Err(AppError::ValidationError(
                        "Cannot unlink the only authentication method".to_string(),
                    ));
                }

                tx.oauth().unlink_account(user_id, &provider_id).await?;

                tx.commit().await?;

                Ok(())
            }
        })
        .await?;

        tracing::info!(
            event = "oauth_account_unlinked",
            provider = provider_id,
            user_id = %user_id,
        );

        Ok(())
    }

    /// Counts the auth methods left after removing `provider_id`: a usable
    /// password plus other linked providers that are still enabled.
    fn remaining_auth_methods(
        &self,
        accounts: &[OAuthAccount],
        provider_id: &str,
        password_hash: &str,
    ) -> usize {
        let has_usable_password = !is_unusable_password_hash(password_hash);
        let remaining_enabled_oauth_accounts = accounts
            .iter()
            .filter(|account| {
                account.provider_id != provider_id
                    && self.providers.contains_key(&account.provider_id)
            })
            .count();

        has_usable_password as usize + remaining_enabled_oauth_accounts
    }

    /// Lists all external identities linked to the given user.
    pub async fn list_linked_accounts(&self, user_id: Uuid) -> Result<Vec<OAuthAccount>, AppError> {
        self.store.oauth().list_accounts_for_user(user_id).await
    }

    /// Whether the initiating session is still live, under a row lock.
    async fn session_is_live(
        &self,
        tx: &mut dyn StoreTx,
        user_id: Uuid,
        session_hash: Option<&str>,
    ) -> Result<bool, AppError> {
        let Some(hash) = session_hash.filter(|hash| !hash.is_empty()) else {
            return Ok(false);
        };

        let Some(session) = tx.sessions().get_session_locked(hash, user_id).await? else {
            return Ok(false);
        };

        let idle = chrono::Duration::from_std(self.config.session.idle_timeout())
            .map_err(|_| AppError::Internal)?;
        let now = Utc::now();
        Ok(now <= session.absolute_expires_at && now <= session.last_active_at + idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "postgres")]
    use async_trait::async_trait;
    #[cfg(feature = "postgres")]
    use sqlx::PgPool;
    #[cfg(feature = "postgres")]
    use sqlx::postgres::PgPoolOptions;
    #[cfg(feature = "postgres")]
    use sqlx::{Connection, PgConnection};

    #[derive(Debug)]
    #[cfg(feature = "postgres")]
    struct MockProvider {
        id: &'static str,
        user_info: UserInfo,
        exchange_fail: bool,
    }

    #[async_trait]
    #[cfg(feature = "postgres")]
    impl OAuthProvider for MockProvider {
        fn id(&self) -> &'static str {
            self.id
        }

        fn auth_url(&self, state: &str, code_challenge: &str) -> String {
            format!("https://mock.provider/auth?state={state}&code_challenge={code_challenge}")
        }

        async fn exchange_code(
            &self,
            code: &str,
            _code_verifier: &str,
        ) -> Result<crate::oauth::provider::TokenResponse, AppError> {
            if self.exchange_fail || code == "bad_code" {
                return Err(AppError::OAuthProviderError);
            }
            Ok(crate::oauth::provider::TokenResponse {
                access_token: "mock_access_token".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: None,
                expires_in: Some(3600),
                id_token: None,
                raw: HashMap::new(),
            })
        }

        async fn fetch_user_info(
            &self,
            _tokens: &crate::oauth::provider::TokenResponse,
        ) -> Result<UserInfo, AppError> {
            Ok(self.user_info.clone())
        }
    }

    #[cfg(feature = "postgres")]
    fn test_service_with_mock(user_info: UserInfo, exchange_fail: bool) -> OAuthService {
        let mut cfg = Config {
            database_url: "postgres://postgres:postgres@127.0.0.1:1/postgres".to_string(),
            ..Default::default()
        };
        cfg.oauth.state_secret = "01234567890123456789012345678901".to_string();
        let cfg_arc = Arc::new(cfg);
        let pool = PgPoolOptions::new()
            .connect_lazy(&cfg_arc.database_url)
            .expect("lazy pool");
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let session_service = Arc::new(SessionService::new(
            Arc::clone(&store),
            Arc::clone(&cfg_arc),
        ));
        let totp_service = Arc::new(crate::totp::service::TotpService::new(
            Arc::clone(&store),
            Arc::clone(&cfg_arc),
            Arc::new(crate::config::AppConfig::default()),
        ));

        let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
        providers.insert(
            "google".to_string(),
            Arc::new(MockProvider {
                id: "google",
                user_info,
                exchange_fail,
            }),
        );

        OAuthService::with_providers(
            store,
            cfg_arc,
            session_service,
            totp_service,
            providers,
            Arc::new(crate::db::InMemorySharedStateStore::new()),
        )
    }

    #[cfg(feature = "postgres")]
    fn alice_user_info() -> UserInfo {
        UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_123".to_string(),
            email: Some("alice@example.com".to_string()),
            email_verified: true,
            name: Some("Alice".to_string()),
            avatar_url: None,
        }
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_provider_lookup_and_not_found() {
        let svc = test_service_with_mock(alice_user_info(), false);

        assert!(svc.provider("google").is_ok());
        assert!(matches!(
            svc.provider("github"),
            Err(AppError::OAuthProviderNotFound)
        ));
        assert!(matches!(
            svc.provider("discord"),
            Err(AppError::OAuthProviderNotFound)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_get_authorization_url_sets_cookie_and_params() {
        let svc = test_service_with_mock(alice_user_info(), false);

        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", Some("/dashboard".to_string()))
            .expect("auth url");

        assert!(auth_url.contains("https://mock.provider/auth?state="));
        assert!(auth_url.contains("code_challenge="));
        assert!(set_cookie.contains("oauth_state="));
        assert!(set_cookie.contains("Path=/"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_handle_callback_invalid_state_rejection() {
        let svc = test_service_with_mock(alice_user_info(), false);

        // Missing cookie
        let res = svc
            .handle_callback_extended("google", "code123", "state123", None, "cookie", None, None)
            .await;
        assert!(matches!(res, Err(AppError::OAuthStateInvalid)));

        // Tampered cookie
        let res = svc
            .handle_callback_extended(
                "google",
                "code123",
                "state123",
                Some("oauth_state=invalid.signature"),
                "cookie",
                None,
                None,
            )
            .await;
        assert!(matches!(res, Err(AppError::OAuthStateInvalid)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_handle_callback_empty_code_rejection() {
        let svc = test_service_with_mock(alice_user_info(), false);

        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = auth_url
            .split("state=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();

        let res = svc
            .handle_callback_extended(
                "google",
                "",
                state_token,
                Some(&set_cookie),
                "cookie",
                None,
                None,
            )
            .await;
        assert!(matches!(res, Err(AppError::OAuthCodeInvalid)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_handle_callback_pre_hijacking_guard_rejects_unverified_provider_email() {
        let unverified_user_info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_unverified".to_string(),
            email: Some("victim@example.com".to_string()),
            email_verified: false,
            name: None,
            avatar_url: None,
        };
        let svc = test_service_with_mock(unverified_user_info, false);

        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = auth_url
            .split("state=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();

        // Must reject with 400 OAuthEmailUnverified BEFORE any database queries
        let res = svc
            .handle_callback_extended(
                "google",
                "valid_code",
                state_token,
                Some(&set_cookie),
                "cookie",
                None,
                None,
            )
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailUnverified)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_handle_callback_rejects_empty_verified_email() {
        let empty_email_user_info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_empty".to_string(),
            email: Some("   ".to_string()),
            email_verified: true,
            name: None,
            avatar_url: None,
        };
        let svc = test_service_with_mock(empty_email_user_info, false);

        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = auth_url
            .split("state=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();

        let res = svc
            .handle_callback_extended(
                "google",
                "valid_code",
                state_token,
                Some(&set_cookie),
                "cookie",
                None,
                None,
            )
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailRequired)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_handle_callback_rejects_missing_email() {
        let missing_email_user_info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_missing".to_string(),
            email: None,
            email_verified: true,
            name: None,
            avatar_url: None,
        };
        let svc = test_service_with_mock(missing_email_user_info, false);

        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = auth_url
            .split("state=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();

        let res = svc
            .handle_callback_extended(
                "google",
                "valid_code",
                state_token,
                Some(&set_cookie),
                "cookie",
                None,
                None,
            )
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailRequired)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_link_identity_to_user_rejects_missing_email() {
        let svc = test_service_with_mock(alice_user_info(), false);
        let info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_missing".to_string(),
            email: None,
            email_verified: true,
            name: None,
            avatar_url: None,
        };
        let res = svc
            .link_identity_to_user(Uuid::new_v4(), "google", &info)
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailRequired)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_link_identity_to_user_rejects_empty_email() {
        let svc = test_service_with_mock(alice_user_info(), false);
        let info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_empty".to_string(),
            email: Some("   ".to_string()),
            email_verified: true,
            name: None,
            avatar_url: None,
        };
        let res = svc
            .link_identity_to_user(Uuid::new_v4(), "google", &info)
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailRequired)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_link_identity_to_user_rejects_unverified_email() {
        let svc = test_service_with_mock(alice_user_info(), false);
        let info = UserInfo {
            provider_id: "google".to_string(),
            provider_user_id: "goog_unverified".to_string(),
            email: Some("valid@example.com".to_string()),
            email_verified: false,
            name: None,
            avatar_url: None,
        };
        let res = svc
            .link_identity_to_user(Uuid::new_v4(), "google", &info)
            .await;
        assert!(matches!(res, Err(AppError::OAuthEmailUnverified)));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_facebook_provision_race_rejects_collision() {
        let Some(ctx) = setup_oauth_db_context().await else {
            return;
        };
        let email = format!("fb-raced-{}@example.com", Uuid::new_v4().simple());
        let provider_user_id = format!("fb-raced-{}", Uuid::new_v4().simple());
        let victim_hash = "argon2id$victim-known-hash";
        let victim_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, email_verified) \
             VALUES ($1, $2, TRUE) RETURNING id",
        )
        .bind(&email)
        .bind(victim_hash)
        .fetch_one(&ctx.pool)
        .await
        .expect("seed verified local user");

        let svc = oauth_service_over_pool(
            &ctx.pool,
            Arc::clone(&ctx.config),
            UserInfo {
                provider_id: "facebook".to_string(),
                provider_user_id: provider_user_id.clone(),
                email: Some(email.clone()),
                email_verified: false,
                name: None,
                avatar_url: None,
            },
        );

        // The account exists before provisioning creates it, so the insert
        // loses the race and converges through the raced-user collision reject.
        let res = svc
            .provision_user_with_link("facebook", &email, &provider_user_id)
            .await;
        match res {
            Err(AppError::OAuthAccountLinkConflict) => {}
            Err(e) => panic!("raced facebook collision must conflict, got {e:?}"),
            Ok(_) => panic!("raced facebook collision must reject, got Ok"),
        }

        let victim: (String, bool, String) =
            sqlx::query_as("SELECT email, email_verified, password_hash FROM users WHERE id = $1")
                .bind(victim_id)
                .fetch_one(&ctx.pool)
                .await
                .expect("read victim row");
        assert_eq!(victim, (email.clone(), true, victim_hash.to_string()));

        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM users WHERE email = $1), \
                    (SELECT COUNT(*) FROM oauth_accounts \
                     WHERE provider_user_id = $2), \
                    (SELECT COUNT(*) FROM sessions WHERE user_id = $3)",
        )
        .bind(&email)
        .bind(&provider_user_id)
        .bind(victim_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("count rows");
        assert_eq!(counts, (1, 0, 0));
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_facebook_provision_race_converges_on_same_identity_link() {
        let Some(ctx) = setup_oauth_db_context().await else {
            return;
        };
        let email = format!("fb-same-{}@example.com", Uuid::new_v4().simple());
        let provider_user_id = format!("fb-same-{}", Uuid::new_v4().simple());
        let svc = oauth_service_over_pool(
            &ctx.pool,
            Arc::clone(&ctx.config),
            UserInfo {
                provider_id: "facebook".to_string(),
                provider_user_id: provider_user_id.clone(),
                email: Some(email.clone()),
                email_verified: false,
                name: None,
                avatar_url: None,
            },
        );

        let winner = svc
            .provision_user_with_link("facebook", &email, &provider_user_id)
            .await
            .expect("initial facebook provisioning");
        assert!(winner.is_created);

        // Simulates the loser of two same-identity first logins reaching the
        // raced-user convergence: the winner already linked this identity.
        let raced = svc
            .provision_user_with_link("facebook", &email, &provider_user_id)
            .await;
        match raced {
            Ok(link) => {
                assert_eq!(link.user.id, winner.user.id);
                assert_eq!(link.account.user_id, winner.user.id);
                assert!(!link.is_created);
            }
            Err(e) => panic!("same-identity race must converge on the winner, got {e:?}"),
        }

        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM users WHERE email = $1), \
                    (SELECT COUNT(*) FROM oauth_accounts \
                     WHERE provider_id = 'facebook' AND provider_user_id = $2), \
                    (SELECT COUNT(*) FROM sessions WHERE user_id = $3)",
        )
        .bind(&email)
        .bind(&provider_user_id)
        .bind(winner.user.id)
        .fetch_one(&ctx.pool)
        .await
        .expect("count rows");
        assert_eq!(counts, (1, 1, 0));
        let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
            .bind(winner.user.id)
            .fetch_one(&ctx.pool)
            .await
            .expect("read verification state");
        assert!(!verified, "Facebook provisioning must not verify the email");
    }

    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn test_clear_state_cookie_and_state_mgr_accessors() {
        let svc = test_service_with_mock(alice_user_info(), false);
        let clear_cookie = svc.clear_state_cookie();
        assert!(clear_cookie.contains("Max-Age=0"));
        assert!(clear_cookie.contains("oauth_state="));
        assert_eq!(svc.state_mgr().cookie_name, "oauth_state");
    }

    #[test]
    fn test_callback_result_debug_redacts_raw_token() {
        let now = Utc::now();
        let result = OAuthCallbackResult {
            session: Session {
                id: Uuid::new_v4(),
                user_id: Uuid::new_v4(),
                token_hash: "session-hash".to_string(),
                created_at: now,
                last_active_at: now,
                absolute_expires_at: now,
                session_type: "cookie".to_string(),
                csrf_token: None,
            },
            raw_token: "live-bearer-token".to_string(),
            user: User {
                id: Uuid::new_v4(),
                email: "alice@example.com".to_string(),
                password_hash: OAUTH_UNUSABLE_PASSWORD_HASH.to_string(),
                email_verified: true,
                created_at: now,
                updated_at: now,
            },
            redirect_url: "/".to_string(),
            clear_cookie_header: "oauth_state=; Max-Age=0".to_string(),
            is_linked: false,
            is_created: false,
        };

        let debug = format!("{result:?}");
        assert!(!debug.contains("live-bearer-token"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn callback_outcome_debug_redacts_the_challenge_token() {
        let outcome = OAuthCallbackOutcome::TwoFactorRequired {
            challenge_token: "live-challenge-token".to_string(),
            redirect_url: "/app/settings".to_string(),
            clear_cookie_header: "oauth_state=; Max-Age=0".to_string(),
        };

        let debug = format!("{outcome:?}");
        assert!(!debug.contains("live-challenge-token"));
        assert!(debug.contains("[REDACTED]"));
        // Not secret: the same header is printed for a completed login.
        assert!(debug.contains("oauth_state=; Max-Age=0"));
        assert!(debug.contains("/app/settings"));
    }

    /// A verified user with an enabled factor, plus a service whose provider resolves to
    /// that user, so the callback's gate takes the challenge branch.
    #[cfg(feature = "postgres")]
    async fn gate_user_with_enabled_factor(ctx: &OAuthDbContext) -> (Uuid, OAuthService) {
        let email = format!("totp-oauth-{}@example.com", Uuid::new_v4().simple());
        let user_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, email_verified) \
             VALUES ($1, $2, TRUE) RETURNING id",
        )
        .bind(&email)
        .bind(OAUTH_UNUSABLE_PASSWORD_HASH)
        .fetch_one(&ctx.pool)
        .await
        .expect("seed user");
        // The gate only reads `enabled`; the blob's shape is irrelevant here.
        sqlx::query(
            "INSERT INTO totp_secrets (user_id, encrypted_secret, enabled) \
             VALUES ($1, $2, TRUE)",
        )
        .bind(user_id)
        .bind(vec![0u8; 44])
        .execute(&ctx.pool)
        .await
        .expect("seed enabled factor");

        let service = oauth_service_over_pool(
            &ctx.pool,
            Arc::clone(&ctx.config),
            UserInfo {
                provider_id: "google".to_string(),
                provider_user_id: format!("goog_{}", Uuid::new_v4().simple()),
                email: Some(email),
                email_verified: true,
                name: None,
                avatar_url: None,
            },
        );
        (user_id, service)
    }

    /// A failed challenge mint is infrastructure, not user input: it must surface as
    /// `TwoFactorUnavailable` (503) rather than a `Database` error (500).
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn challenge_mint_failure_maps_to_two_factor_unavailable() {
        let Some(ctx) = setup_oauth_db_context().await else {
            return;
        };
        let (user_id, svc) = gate_user_with_enabled_factor(&ctx).await;

        let injection = reject_challenge_inserts_for(&ctx.pool, user_id).await;
        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = extract_state_token(&auth_url);
        let result = svc
            .handle_callback_extended(
                "google",
                "valid_code",
                &state_token,
                Some(&set_cookie),
                "cookie",
                Some("127.0.0.1"),
                Some("test-agent"),
            )
            .await;
        // Disarm before asserting: a panicking assertion must not leave the trigger behind.
        injection.disarm().await;

        let error = result.expect_err("the challenge insert is injected to fail");
        assert!(
            matches!(error, AppError::TwoFactorUnavailable),
            "a mint failure must not surface as a database error, got {error:?}"
        );

        let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("count sessions");
        assert_eq!(sessions, 0, "the failure must not issue a session");
    }

    /// Discarding global subscriber that reports maximum interest.
    #[cfg(feature = "postgres")]
    struct DiscardSubscriber;

    #[cfg(feature = "postgres")]
    impl tracing::Subscriber for DiscardSubscriber {
        fn register_callsite(
            &self,
            metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            if metadata.level() <= &tracing::Level::DEBUG {
                tracing::subscriber::Interest::always()
            } else {
                tracing::subscriber::Interest::never()
            }
        }

        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.level() <= &tracing::Level::DEBUG
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::DEBUG)
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(0xDEAD)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Keeps `get_global` from being `NoSubscriber`, so a callsite first reached on a
    /// subscriber-less thread is not cached as `Interest::never()` for the whole process.
    ///
    /// Mirrors `tests/common/mod.rs::install_global_log_sink`, which this test target cannot import.
    #[cfg(feature = "postgres")]
    fn install_global_log_sink() {
        static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(DiscardSubscriber);
            tracing::callsite::rebuild_interest_cache();
        });
    }

    /// Drive the injected mint failure the way the callback does. Returns `false` when the
    /// DB-backed suite is skipped.
    #[cfg(feature = "postgres")]
    async fn drive_rejected_challenge_mint() -> bool {
        let Some(ctx) = setup_oauth_db_context().await else {
            return false;
        };
        let (user_id, svc) = gate_user_with_enabled_factor(&ctx).await;
        let injection = reject_challenge_inserts_for(&ctx.pool, user_id).await;
        let (auth_url, set_cookie) = svc
            .get_authorization_url("google", None)
            .expect("init flow");
        let state_token = extract_state_token(&auth_url);
        let result = svc
            .handle_callback_extended(
                "google",
                "valid_code",
                &state_token,
                Some(&set_cookie),
                "cookie",
                Some("127.0.0.1"),
                Some("test-agent"),
            )
            .await;
        injection.disarm().await;

        let error = result.expect_err("the challenge insert is injected to fail");
        assert!(
            matches!(error, AppError::TwoFactorUnavailable),
            "a mint failure must not surface as a database error, got {error:?}"
        );
        true
    }

    /// The mint-failure log must carry the SQLx cause: `AppError`'s display is a fixed
    /// summary, so without the source a real mint failure is undiagnosable.
    #[test]
    #[cfg(feature = "postgres")]
    fn challenge_mint_failure_logs_the_underlying_database_error() {
        install_global_log_sink();
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));

        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .expect("log buffer poisoned")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let subscriber = tracing_subscriber::fmt::Subscriber::builder()
            .with_writer({
                let buffer = Arc::clone(&buffer);
                move || Capture(Arc::clone(&buffer))
            })
            .finish();
        // A current-thread runtime keeps the dispatcher on the thread that polls the future.
        let ran = tracing::dispatcher::with_default(
            &tracing::dispatcher::Dispatch::new(subscriber),
            || {
                // Repairs callsites cached as `never` before the global sink existed.
                tracing::callsite::rebuild_interest_cache();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(drive_rejected_challenge_mint())
            },
        );
        let logs = String::from_utf8(buffer.lock().expect("log buffer poisoned").clone())
            .expect("logs are UTF-8");
        if !ran {
            return;
        }
        assert!(
            logs.contains("injected challenge insert failure"),
            "the log must carry the SQLx cause: {logs}"
        );
        assert!(
            !logs.contains(OAUTH_UNUSABLE_PASSWORD_HASH),
            "the log must not carry the credential hash: {logs}"
        );
    }

    /// A cleanup that stalls before it can connect must not hold the dropping thread
    /// past its bound.
    #[tokio::test]
    #[cfg(feature = "postgres")]
    async fn cleanup_stalled_before_connecting_returns_at_the_deadline() {
        // A lazy pool never connects; `Drop` reads only its options, and the stall parks
        // the cleanup before it would use them, so this test needs no database.
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://cleanup@127.0.0.1:1/stalled")
            .expect("build lazy pool");
        let deadline = std::time::Duration::from_millis(100);
        let stall = std::sync::Arc::new(CleanupStall::new(CLEANUP_STALL));
        let injection = RejectedChallengeInsert {
            pool,
            trigger: format!("oauth_test_stalled_cleanup_{}", Uuid::new_v4().simple()),
            armed: true,
            stall: Some(std::sync::Arc::clone(&stall)),
            deadline: Some(deadline),
        };

        let started = std::time::Instant::now();
        drop(injection);
        let elapsed = started.elapsed();
        // Releases the detached thread, so it cannot outlive the test.
        stall.abandon();

        assert!(
            elapsed >= deadline,
            "the cleanup must get its whole bound before it is abandoned, took {elapsed:?}"
        );
        assert!(
            elapsed <= deadline + CLEANUP_SLACK,
            "the bound must release the dropping thread, took {elapsed:?}"
        );
    }

    #[cfg(feature = "postgres")]
    struct OAuthDbContext {
        pool: PgPool,
        config: Arc<Config>,
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }

    #[cfg(feature = "postgres")]
    async fn setup_oauth_db_context() -> Option<OAuthDbContext> {
        let guard = crate::db::DB_TEST_LOCK.lock().await;
        dotenvy::dotenv().ok();
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) => url,
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "DATABASE_URL must be set in CI: DB-backed tests must never skip silently"
                );
                eprintln!("SKIP: DB-backed oauth tests need DATABASE_URL");
                return None;
            }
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

        let mut config = Config {
            database_url: url,
            ..Default::default()
        };
        config.oauth.state_secret = "01234567890123456789012345678901".to_string();
        Some(OAuthDbContext {
            pool,
            config: Arc::new(config),
            _guard: guard,
        })
    }

    #[cfg(feature = "postgres")]
    fn oauth_service_over_pool(
        pool: &PgPool,
        config: Arc<Config>,
        user_info: UserInfo,
    ) -> OAuthService {
        let store: Arc<dyn crate::db::DatabaseStore> =
            Arc::new(crate::db::postgres::PostgresStore::new(pool.clone()));
        let session_service =
            Arc::new(SessionService::new(Arc::clone(&store), Arc::clone(&config)));
        let totp_service = Arc::new(crate::totp::service::TotpService::new(
            Arc::clone(&store),
            Arc::clone(&config),
            Arc::new(crate::config::AppConfig::default()),
        ));
        let mut providers: HashMap<String, Arc<dyn OAuthProvider>> = HashMap::new();
        providers.insert(
            "google".to_string(),
            Arc::new(MockProvider {
                id: "google",
                user_info,
                exchange_fail: false,
            }),
        );
        OAuthService::with_providers(
            store,
            config,
            session_service,
            totp_service,
            providers,
            Arc::new(crate::db::InMemorySharedStateStore::new()),
        )
    }

    #[cfg(feature = "postgres")]
    fn extract_state_token(auth_url: &str) -> String {
        auth_url
            .split("state=")
            .nth(1)
            .expect("auth url carries a state")
            .split('&')
            .next()
            .expect("state value")
            .to_string()
    }

    /// Rejects `two_factor_tokens` inserts for one user, so the mint fails on infrastructure.
    ///
    /// The trigger name is unique per run, so residue from a crashed run cannot block a
    /// later one, and the predicate is scoped to one freshly created user.
    #[cfg(feature = "postgres")]
    struct RejectedChallengeInsert {
        pool: PgPool,
        trigger: String,
        armed: bool,
        /// Test seam: parks the cleanup thread before it connects. See `CleanupStall`.
        stall: Option<std::sync::Arc<CleanupStall>>,
        /// Bound on cleanup completion before abandoning the drop. Defaults to [`CLEANUP_DEADLINE`].
        deadline: Option<std::time::Duration>,
    }

    #[cfg(feature = "postgres")]
    impl RejectedChallengeInsert {
        async fn install(pool: &PgPool, user_id: Uuid) -> Self {
            let trigger = format!("oauth_test_reject_challenge_{}", Uuid::new_v4().simple());
            // Only a generated identifier and a `Uuid` are interpolated; a trigger
            // predicate cannot take binds.
            let statements = [
                format!(
                    "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql \
                     AS $$ BEGIN RAISE EXCEPTION 'injected challenge insert failure'; END $$"
                ),
                format!(
                    "CREATE TRIGGER {trigger} BEFORE INSERT ON two_factor_tokens FOR EACH ROW \
                     WHEN (NEW.user_id = '{user_id}') EXECUTE FUNCTION {trigger}()"
                ),
            ];
            for statement in statements {
                sqlx::query(sqlx::AssertSqlSafe(statement))
                    .execute(pool)
                    .await
                    .expect("install challenge-insert rejection");
            }
            Self {
                pool: pool.clone(),
                trigger,
                armed: true,
                stall: None,
                deadline: None,
            }
        }

        /// Remove the injection now. The guard stays armed until both drops commit, so a
        /// failing or cancelled drop leaves `Drop` to retry.
        async fn disarm(mut self) {
            let mut connection = self.pool.acquire().await.expect("cleanup connection");
            drop_injection(&mut connection, self.drop_statements())
                .await
                .expect("drop challenge-insert rejection");
            self.armed = false;
        }

        fn drop_statements(&self) -> [String; 2] {
            [
                format!(
                    "DROP TRIGGER IF EXISTS {} ON two_factor_tokens",
                    self.trigger
                ),
                format!("DROP FUNCTION IF EXISTS {}()", self.trigger),
            ]
        }
    }

    /// Bound on the cleanup drops: `DROP TRIGGER` takes `ACCESS EXCLUSIVE`, so another
    /// backend holding the table would otherwise hang the test binary.
    #[cfg(feature = "postgres")]
    const CLEANUP_TIMEOUT: &str = "5s";

    /// Bound on the whole cleanup — connect plus both drops — measured from thread spawn.
    ///
    /// Nothing bounds the connect: `PgConnectOptions` has no connect timeout, and the
    /// pool's `acquire_timeout` does not apply to the raw connection `Drop` opens. Two
    /// statements may legitimately spend `CLEANUP_TIMEOUT` each, so the floor is just
    /// over 10s. The value is deliberately far above it: expiry detaches the cleanup
    /// thread, which can still drop a trigger a later test has already re-installed, so
    /// detaching must stay a last resort. Tests may override this bound via
    /// `RejectedChallengeInsert.deadline`.
    #[cfg(feature = "postgres")]
    const CLEANUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

    /// How late the dropping frame may return after the deadline before it counts
    /// as stuck.
    #[cfg(feature = "postgres")]
    const CLEANUP_SLACK: std::time::Duration = std::time::Duration::from_secs(5);

    /// How long the proof test parks the cleanup: past the test deadline, so an
    /// unbounded wait trips the elapsed assertion instead of hanging the binary.
    #[cfg(feature = "postgres")]
    const CLEANUP_STALL: std::time::Duration = std::time::Duration::from_millis(500);

    /// Drop the trigger and its function in one bounded transaction.
    ///
    /// `IF EXISTS` makes a retry after a timeout safe.
    #[cfg(feature = "postgres")]
    async fn drop_injection(
        connection: &mut PgConnection,
        statements: [String; 2],
    ) -> Result<(), sqlx::Error> {
        let mut transaction = connection.begin().await?;
        for timeout in [
            format!("SET LOCAL lock_timeout = '{CLEANUP_TIMEOUT}'"),
            format!("SET LOCAL statement_timeout = '{CLEANUP_TIMEOUT}'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(timeout))
                .execute(&mut *transaction)
                .await?;
        }
        for statement in statements {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await
    }

    /// Test seam that parks the cleanup thread before it connects.
    ///
    /// The real failure mode — a connect that neither completes nor is refused — cannot
    /// be produced deterministically against a live server, so a test hands the guard a
    /// gate instead.
    #[cfg(feature = "postgres")]
    struct CleanupStall {
        park_for: std::time::Duration,
        released: std::sync::Mutex<Option<bool>>,
        wake: std::sync::Condvar,
    }

    #[cfg(feature = "postgres")]
    impl CleanupStall {
        fn new(park_for: std::time::Duration) -> Self {
            Self {
                park_for,
                released: std::sync::Mutex::new(None),
                wake: std::sync::Condvar::new(),
            }
        }

        /// Park until the test releases the gate or `park_for` lapses; report whether
        /// the cleanup should run. A lapsed park gives up, so an unbounded wait fails
        /// instead of hanging.
        fn park(&self) -> bool {
            let (released, _) = self
                .wake
                .wait_timeout_while(
                    self.released.lock().expect("stall gate"),
                    self.park_for,
                    |outcome| outcome.is_none(),
                )
                .expect("stall gate");
            released.unwrap_or(false)
        }

        /// Release a parked cleanup without letting it touch the database.
        fn abandon(&self) {
            *self.released.lock().expect("stall gate") = Some(false);
            self.wake.notify_all();
        }
    }

    #[cfg(feature = "postgres")]
    impl Drop for RejectedChallengeInsert {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let options = self.pool.connect_options();
            let statements = self.drop_statements();
            let stall = self.stall.take();
            let deadline = self.deadline.unwrap_or(CLEANUP_DEADLINE);
            let (finished, cleanup_done) = std::sync::mpsc::channel::<()>();
            // A panicking assertion cannot await: finish the drops on a scratch thread with
            // its own runtime so the trigger cannot leak into another test binary.
            let cleanup = std::thread::spawn(move || {
                // Disconnected when this closure returns or panics, so it signals "finished".
                let _finished = finished;
                if let Some(stall) = stall
                    && !stall.park()
                {
                    return;
                }
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        tracing::warn!("oauth injection cleanup skipped: {error}");
                        return;
                    }
                };
                let dropped = runtime.block_on(async move {
                    tokio::time::timeout(deadline, async {
                        let mut connection = PgConnection::connect_with(&options).await?;
                        drop_injection(&mut connection, statements).await
                    })
                    .await
                    .map_err(|_| sqlx::Error::PoolTimedOut)?
                });
                if let Err(error) = dropped {
                    tracing::warn!(
                        "oauth injection cleanup failed ({CLEANUP_TIMEOUT} lock timeout): {error}"
                    );
                }
            });
            let expired = matches!(
                cleanup_done.recv_timeout(deadline),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            );
            if expired {
                // The thread is detached from here on: it may still reach the database,
                // which is why `CLEANUP_DEADLINE` is sized to make this path unreachable
                // in practice.
                tracing::warn!(
                    "oauth injection cleanup abandoned after {deadline:?}: still running"
                );
                return;
            }
            if cleanup.join().is_err() {
                tracing::warn!("oauth injection cleanup thread panicked");
            }
        }
    }

    #[cfg(feature = "postgres")]
    async fn reject_challenge_inserts_for(pool: &PgPool, user_id: Uuid) -> RejectedChallengeInsert {
        RejectedChallengeInsert::install(pool, user_id).await
    }
}
