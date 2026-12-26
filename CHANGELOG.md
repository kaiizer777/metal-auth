# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking:** the two-factor public surface gained variants and attributes. `OAuthCallbackOutcome`
  has a `TwoFactorRequired { challenge_token, clear_cookie_header }` arm, `RateLimitRejection::Exceeded`
  carries the sliding window's remaining whole seconds (`Exceeded(u64)`, previously a unit variant), and
  `ErrorCode`/`AppError` carry the TOTP codes. `ErrorCode`, `AppError`, `RateLimitRejection`, and
  `OAuthCallbackOutcome` are now `#[non_exhaustive]`, so an exhaustive `match` on any of them must add a
  wildcard arm.
- **Breaking:** `OAuthService::new`, `OAuthService::with_providers`, and `OAuthService::new_with_manager`
  take a required `Arc<TotpService>`; session issuance is gated on the account's second factor, so a
  service built without it could not enforce that gate.
- **Breaking:** `ASYNC_EMAIL_DISPATCH=false` is now rejected at boot (`Config::validate`). Email
  delivery is always detached, so the flag no longer controls anything. Migration: unset
  `ASYNC_EMAIL_DISPATCH` or set it to `true`.
- **Breaking:** `EmailDispatcher::new` no longer takes a dispatch-mode flag; it always delivers on a
  detached task. Inline (blocking) dispatch moved to `EmailDispatcher::new_blocking`, available only
  with the `test-utils` feature.
- **Breaking:** `OAuthService::link_account` is removed; use `OAuthService::link_account_identity`,
  which takes the provider slug, authorization code, state, and state cookie header explicitly.
- **Breaking:** the `metal_auth::oauth::create_provider` re-export is removed; use
  `metal_auth::oauth::provider::create_provider`. The crate root never exported it.
- **Breaking:** the `handler::oauth::link_account` and `handler::oauth::unlink_account` handlers now
  return `Response` instead of `Result<_, AppError>`. They build their error responses internally so
  a failed call can also clear the provider-scoped `oauth_state` cookie; router registration is
  unchanged.
- **Breaking:** `POST /auth/totp/enroll` now requires the account password, and
  `POST /auth/oauth/{provider}/unlink` takes the same fresh-auth proof body as `DELETE /auth/totp`
  (exactly one of `password` or `totp_code`), so a live session alone can no longer rotate a pending
  TOTP secret or remove a linked provider. A `totp_code` sent to enrolment is a `VALIDATION_ERROR`
  before any budget is spent: no factor exists to verify before enrolment, and an enabled factor
  refuses re-enrolment. Unlink also charges the shared `totp:ip`/`totp:user` budgets, enforces
  `OAUTH_BODY_LIMIT` like link, and re-checks a verified password against the live credential under
  the users-row lock.
- An OAuth-only account (no usable password, no TOTP factor) cannot satisfy that proof, so it can
  neither enrol TOTP nor unlink a provider. This is a known capability regression of the
  proof-only contract above.
- **Breaking:** building a router without a TOTP encryption key now fails at startup. `create_router`,
  `routes_with_app_state`, `routes_with_state`, and `totp::routes`/`totp_routes` all reject a keyless
  configuration, and the three that previously returned a bare `Router` now return
  `Result<Router, AppError>`.
- **Breaking:** `OAuthCallbackOutcome::TwoFactorRequired` still carries the saved destination. A
  browser OAuth login that requires a second factor is now a `302` back to the sanitized
  destination with the challenge in a short-lived `HttpOnly` `totp_challenge` cookie, instead of
  the former `<destination>#totp_challenge=<token>` fragment; bearer and JSON clients keep the
  `200` JSON challenge body and receive no cookie. The challenge never appears in a `Location`,
  query, or fragment: a fragment leaked the half-authenticated token into browser history,
  bookmarks, and destination-page JavaScript.
- **Breaking:** a TOTP challenge is single-live. Minting a new one revokes the user's prior
  challenges in the same transaction, so a later login invalidates an earlier pending challenge
  (multi-tab and multi-device logins supersede each other, matching the reset flow). The
  enrolment-confirmation code is also burned on success, so it cannot be replayed at login inside
  its acceptance window. On standalone (non-replica-set) MongoDB, minting fails closed with
  `TransactionNotSupported` because the single-live revoke-and-mint needs one transaction; a
  replica set is required for transactional TOTP flows on MongoDB.
- **Breaking:** `TotpService::generate_two_factor_token` takes the credential that authorized the
  challenge, and each challenge is bound to a snapshot of it and rejected once that no longer
  matches. The accompanying migration deletes every existing challenge row before adding
  `credential_hash TEXT NOT NULL`, so any challenge in flight at deploy time is invalidated and the
  affected user must sign in again to receive a new one. Direct inserts into `two_factor_tokens` must
  now supply `credential_hash`.
- **Breaking:** `Config` is the only runtime settings source. It gains `auth: AppConfig` and
  `trust_proxy_hops: u8`, so every `Config` literal must set both; `MAX_CONNECTIONS` and
  `TRUST_PROXY_HOPS` are now environment keys read by `Config::from_env`.
- **Breaking:** the library no longer loads `.env` files. `Config::from_env` reads the process
  environment only, `AppConfig::from_env` is removed, and `Auth::from_env` is the single
  environment-based `Auth` constructor. Deployments that relied on the library reading a file
  must load it themselves; `dotenvy` is now a dev-dependency only.
- **Breaking:** auth settings come from the caller's `Config`. `Auth::with_optional_email_sender`
  and `Auth::with_config_and_sender` are removed, `AppState::with_auth_config`,
  `AppState::with_auth_service`, and `AppState::with_email_dispatcher` are removed, and the
  remaining `Auth` and `AppState` constructors no longer take an `Arc<AppConfig>`.
- **Breaking:** handlers take the always-succeeding `PeerAddr` extractor, and the client address is
  the socket peer unless `Config::trust_proxy_hops` is set. `X-Real-IP` is no longer read, and a
  forwarded header is honoured only as its Nth-from-right entry with `N = trust_proxy_hops`.
- **Breaking:** every store operation, on a `MongoStore` and inside an open transaction, now
  returns to the caller within the same 5s budget as the SQL pools' acquire timeout, reporting
  `DatabaseUnavailable` when it elapses. The driver future itself is never dropped: it runs to
  completion on its own task, because a driver call cancelled mid-await can leave session or
  transaction state inconsistent for the next request on the same client. The budget therefore
  bounds the caller's wait, not the server's execution: any write that trips it, commit included,
  is reported as unavailable even though the server may already have applied it.
- **Breaking:** OAuth initiation is POST-only. `GET /oauth/{provider}` and
  `GET /oauth/{provider}/link` are removed; login initiation is `POST /oauth/{provider}`
  (public, session-bound CSRF), link initiation is `POST /oauth/{provider}/link/initiate`
  (authenticated, session-bound CSRF), and `POST /oauth/{provider}/link` still completes
  linking. For a login that completes in the callback (no second factor), the callback
  refuses a login that would replace a different user's live
  session (403, existing session untouched) and fails closed on session-lookup errors;
  same-user, absent, and expired sessions are unchanged. A login that requires TOTP
  returns a challenge first, and this guard does not run when the challenge is redeemed.
- `Config::auth.require_email_verification = false` is documented as a named weakening mode: it
  lets unverified accounts log in and must be selected explicitly.
- Signup and password-reset responses no longer wait for the mailer, and delivery survives a client
  disconnect.
- **Breaking:** `AppState.pool`, `pool()`, and `db()` are removed, and
  `with_configs_dispatcher_and_store` no longer takes a pool. Auth, session, TOTP, and OAuth
  services are constructed with the `Arc<dyn DatabaseStore>` held by `AppState`, and MySQL and
  MongoDB are now fully wired alongside PostgreSQL on all three backends. The Postgres
  `new(pool, ...)` convenience constructors remain.
- **Breaking:** `RateLimiter::with_config`/`with_config_and_capacity`, `OAuthStateManager::new`,
  and `OAuthService::new`/`with_providers` now require an `Arc<dyn SharedStateStore>`, and their
  check/record/reset/validate operations are async and return `Result`. `RateLimiter::new()`,
  `remaining_window`, `entry_count`, the dual-cooldown helpers, and
  `OAuthStateManager::is_consumed`/`mark_consumed` are removed. Rate limits and OAuth state are
  now stored in the database on PostgreSQL, MySQL, and MongoDB, so single-use and budgets hold
  across replicas; there is no in-memory production fallback, and a store error fails closed.
  Upgrades must run the new shared-state migrations
  (`migrations/20240101000009_create_shared_state.sql` on PostgreSQL,
  `migrations/mysql/20240101000006_create_shared_state.sql` on MySQL; MongoDB uses
  collections/indexes). The login account budget is now charged only after a failed credential
  check.

### Fixed

- The bare `routes()` router and hand-built handler state now enforce `RateLimitConfig` over the
  shared store, and an invalid zero-window config is rejected at router build. Logout now
  revokes the server-side session through the service and the HTTP handler on every mount; it is
  idempotent for absent sessions, and store errors propagate.

- A link callback whose initiating user no longer exists now returns 403 instead of a 500.
- OAuth state that would render a cookie above the browser size budget is rejected with 400 instead
  of emitting an over-limit `Set-Cookie`.
- A password reset purges outstanding two-factor challenge tokens for that user, so a challenge
  issued before the reset can no longer mint a session afterwards.
- Expired two-factor challenge tokens are pruned by the background worker at startup and on each
  tick instead of accumulating indefinitely.
- `405 Method Not Allowed` responses advertise the route's actual method set in the `Allow` header
  instead of a hardcoded `POST`.
- A failure while minting an OAuth challenge logs the underlying database error instead of only
  "database error".
- The TOTP used-code prune age rustdoc documents the correct SQL bind position.
- User-row locks are narrowed so unrelated child-row inserts no longer block.
- The test outbox worker no longer leaks rows into the shared test schema that other tests assert on.
- Log-capture tests no longer depend on process-global callsite interest state.
- The failure-injection cleanup is bounded, so a stalled connect fails instead of hanging the suite.
- Two-factor concurrency tests fail with a clear message instead of hanging, and prove lock ordering
  from `pg_locks` rather than elapsed time.

## [v0.3.0] - 2026-12-26

### Breaking Changes

- Startup now rejects an `OAUTH_STATE_COOKIE_NAME` that collides with the session, CSRF or TOTP challenge cookie name, so a configuration that previously booted with a colliding name fails to start.
  Session cookies are now resolved across all `Cookie` header fields and fail closed when values conflict: resolution stops at the second distinct value, cookie-session OAuth callbacks report a session error and keep the OAuth state cookie for a retry (bearer-session callbacks do not resolve session cookies), the public session cookie reader no longer returns a value for conflicting duplicates, and logout treats conflicting session cookies as follows: on a CSRF-protected route, 403 unless the request already carries an authenticated session and its matching CSRF pair; when it does, logout returns 401 without a bearer token, or 204 and clears the cookies. On a route without CSRF protection, logout returns 401 without a bearer token, or 204 and clears the cookies. A conflicting cookie is never treated as a successful logout by itself.
  `CookieResolution` and `resolve_cookie` are now public, so embedders can tell an absent session cookie apart from conflicting duplicates; `read_session_cookie` remains as a lossy wrapper that returns `None` for both and must not be used where a conflict has to fail closed.

- The OAuth account-link endpoint now rejects malformed, non-JSON, or oversized request bodies with the standard JSON error response (`VALIDATION_ERROR`, with status 413 and `"Request body too large"` for oversized bodies), and reports an unsupported provider as 404 even when the body is also invalid. `link_account_op` now accepts `Result<LinkRequest, JsonBodyError>` for the request body.

- Startup now rejects `__Host-` session cookie names unless `cookie_secure` is true, `cookie_path` is `/`, and no `cookie_domain` is set, and rejects `__Secure-` names unless `cookie_secure` is true, instead of emitting cookies that browsers silently drop. Session cookie prefix recognition is case-insensitive per RFC 6265bis, so names matching `__Host-` or `__Secure-` in non-canonical casing are rejected at startup rather than behaving differently across browsers.

### Added

- Add a verification email resend endpoint (`POST /auth/verify/resend`) that reissues a single live verification link without revealing whether the address is registered. Resend requires a transactional store; on a non-transactional store it returns success without issuing a verification link (the service rejects the non-transactional operation and suppresses that error).

### Fixed

- Rehash stored password hashes on successful login when they were created with older Argon2 parameters, so verification cost converges to the configured parameters. A concurrent password change wins over the rehash and the login fails instead of issuing a session for a superseded password.

- Auth routers that do not mount the TOTP verification routes now refuse a TOTP-enabled password login with a server error instead of minting a challenge token that router cannot redeem. `create_router` continues to issue and redeem challenges because it mounts the TOTP routes.

- Facebook logins trust the Facebook identity but never its email: a first login creates an unverified local account, email collisions never auto-link, and concurrent first logins for the same identity converge on one linked account. When the mailbox is proven through email verification or password reset on a previously unverified account, Facebook identities linked while it was unverified are unlinked and the account's sessions are revoked, while Facebook linked after verification is kept.

- Propagate the configured base URL to injected email dispatchers, so verification and password reset links stay absolute when a caller supplies its own dispatcher.

- Login never returns success without a credential: the bare auth router now carries a session service so password logins complete, and a login that cannot deliver a cookie, bearer token, or 2FA challenge fails instead of answering 200.

- Logout now revokes every distinct session presented in the request, whether as session cookie values or a bearer token, up to eight distinct values. Requests presenting more than eight distinct session values, or two distinct session cookie values without a bearer token, are rejected with `SessionInvalid` before any revocation.

- Apply NFC email normalization in MySQL, Mongo, and Microsoft OAuth flows.

- Redeeming a password reset link now marks the account's email verified, since the link was delivered to the mailbox. This unblocks accounts whose verification link was lost or expired.

- Neutralize transaction storage failures during password reset requests so responses do not leak account existence or internal errors; initial account lookup failures still propagate.

- Apply NFC email normalization in Postgres OAuth link_account.

- Require transaction support before rotating password reset tokens and skip dummy reset outbox writes on non-transactional stores, so reset requests on non-transactional stores return success without issuing a token or sending an email.

- Transactions now retry transient PostgreSQL and MySQL deadlocks and serialization failures by structured database error code, so a racing verification resend and token redemption no longer surfaces a database error to the caller.

- Index `verification_tokens.expires_at` and `password_reset_tokens.expires_at` so the periodic token reapers seek instead of scanning the tables on both SQL backends.

- Reject construction when email verification is required but no email sender is configured, instead of silently stranding verification and reset mail. The outbox worker also states once at startup that it is maintenance-only without a sender.

## [v0.2.0] - 2026-12-19

### Breaking Changes

- Upgraded jsonwebtoken to 10 and unified tower-http on a single 0.6 version, exposed the `MIN_CONNECTIONS` environment variable for the database pool floor, made the rate limiter constructors fallible, and made concurrent TOTP enrollment retry the whole transaction on a MySQL deadlock. `RateLimiter::with_config` and `RateLimiter::with_config_and_capacity` now return `Result<Self, ConfigError>`, and `AppConfig::new` and `AuthServiceImpl::new` are crate-private; build auth state through `Config` and `AppState` instead.

### Fixed

- Requests with an expired or missing session now pass CSRF checks as anonymous, while live-session requests still require the matching token pair; TOTP enrolment, disable, and OAuth unlink take exactly one fresh proof rechecked against the live credential, unusable password hashes fail as invalid credentials, malformed bodies are rejected without logging submitted values, and oversized unlink bodies return too-large only for supported providers.

- Outbox rows now record when delivery failed, are purged by failure age, and have settlement fenced to the claimed lease deadline with the failure timestamp stamped at settlement time, expired password-reset tokens are reaped during maintenance, and primary keys added by ALTER are honored. Emails are normalized to canonical NFC form for storage, lookup, and signup validation, MySQL sessions are pinned to UTC, migration discovery and ALTER parsing are checked in parity tests, and MySQL test URL precedence and test pools now resolve correctly and run migrations.

- Email addresses created or looked up through MongoDB and OAuth sign-in are now normalized to the same canonical form as password accounts, so equivalent address spellings resolve to one identity. The package manifest no longer repeats its repository URL as a homepage, and the MySQL and MongoDB test helpers now fail loudly instead of reporting a skip that could never happen.
