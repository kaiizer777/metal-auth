//! Session and CSRF cookie builders and parsers.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
use std::collections::HashSet;

use crate::{
    config::{Config, SessionConfig},
    error::AppError,
};
use http::{HeaderMap, HeaderValue};

/// Name of the CSRF double-submit cookie. Reserved: no other cookie may use it.
pub(crate) const CSRF_COOKIE_NAME: &str = "csrf_token";

/// Trait abstracting access to session cookie configuration.
///
/// Implemented for both [`Config`] and [`SessionConfig`], enabling cookie helpers
/// to accept either full configuration or the session subset directly.
pub trait SessionCookieSource {
    fn cookie_name(&self) -> &str;
    fn idle_timeout_secs(&self) -> u64;
    fn absolute_lifetime_secs(&self) -> u64;
    fn cookie_path(&self) -> &str;
    fn cookie_same_site(&self) -> &str;
    fn cookie_secure(&self) -> bool;
    fn cookie_domain(&self) -> Option<&str>;
}

impl SessionCookieSource for SessionConfig {
    fn cookie_name(&self) -> &str {
        &self.cookie_name
    }
    fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout_secs
    }
    fn absolute_lifetime_secs(&self) -> u64 {
        self.absolute_lifetime_secs
    }
    fn cookie_path(&self) -> &str {
        &self.cookie_path
    }
    fn cookie_same_site(&self) -> &str {
        &self.cookie_same_site
    }
    fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }
    fn cookie_domain(&self) -> Option<&str> {
        self.cookie_domain.as_deref()
    }
}

impl SessionCookieSource for Config {
    fn cookie_name(&self) -> &str {
        self.session.cookie_name()
    }
    fn idle_timeout_secs(&self) -> u64 {
        self.session.idle_timeout_secs()
    }
    fn absolute_lifetime_secs(&self) -> u64 {
        self.session.absolute_lifetime_secs()
    }
    fn cookie_path(&self) -> &str {
        self.session.cookie_path()
    }
    fn cookie_same_site(&self) -> &str {
        self.session.cookie_same_site()
    }
    fn cookie_secure(&self) -> bool {
        self.session.cookie_secure()
    }
    fn cookie_domain(&self) -> Option<&str> {
        self.session.cookie_domain()
    }
}

/// Tokens placed in cookies are hex by construction; anything else is a bug.
/// Values must be RFC 6265 `cookie-octet` (`%x21 / %x23-2B / %x2D-3A /
/// %x3C-5B / %x5D-7E`): graphic ASCII minus `"`, `,`, `;`, `\`, which would
/// split or re-quote the `Set-Cookie` value.
fn valid_token_chars(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E))
}

/// Cookie names follow RFC 6265 `token`: letters, digits, and
/// `!#$%&'*+-.^_`|~` only.
///
/// `SessionConfig::validate` and `OAuthConfig::validate` use this same
/// predicate; builders re-check defensively so an unvalidated config can
/// never produce a splittable `Set-Cookie`.
pub(crate) fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Build a session cookie `Set-Cookie` header value, failing closed on invalid content.
///
/// A `HeaderValue` encoding failure (non-ASCII/control bytes in the token or cookie
/// name) is a server-side bug — hex tokens must always encode — so callers surface
/// `AppError::Internal` (500) instead of emitting an empty `Set-Cookie`.
///
/// # Errors
///
/// Returns `AppError::Internal` when the cookie name or token contains characters
/// that cannot appear in a `Set-Cookie` value.
pub fn build_session_cookie(
    sc: &impl SessionCookieSource,
    raw_id: &str,
) -> Result<HeaderValue, AppError> {
    if !valid_cookie_name(sc.cookie_name()) || !valid_token_chars(raw_id) {
        tracing::error!(event = "cookie_build_failed", kind = "session");
        return Err(AppError::Internal);
    }
    let mut parts = vec![
        format!("{}={}", sc.cookie_name(), raw_id),
        format!("Max-Age={}", sc.absolute_lifetime_secs()),
        format!("Path={}", sc.cookie_path()),
        format!("SameSite={}", sc.cookie_same_site()),
        // HttpOnly is UNCONDITIONAL — intentionally not behind a config flag.
        // This prevents client-side scripts from accessing session tokens, mitigating XSS theft.
        "HttpOnly".to_string(),
    ];
    if sc.cookie_secure() {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = sc.cookie_domain() {
        parts.push(format!("Domain={}", domain));
    }

    HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "session");
        AppError::Internal
    })
}

/// Build a clear-session cookie `Set-Cookie` header value, failing closed on invalid content.
///
/// # Errors
///
/// Returns `AppError::Internal` when the cookie name cannot appear in a `Set-Cookie` value.
pub fn build_clear_cookie(sc: &impl SessionCookieSource) -> Result<HeaderValue, AppError> {
    if !valid_cookie_name(sc.cookie_name()) {
        tracing::error!(event = "cookie_build_failed", kind = "clear");
        return Err(AppError::Internal);
    }
    let mut parts = vec![
        format!("{}=", sc.cookie_name()),
        "Max-Age=0".to_string(),
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string(),
        format!("Path={}", sc.cookie_path()),
        format!("SameSite={}", sc.cookie_same_site()),
        // HttpOnly is unconditional on clear cookie as well to ensure parity with set cookie.
        "HttpOnly".to_string(),
    ];
    if sc.cookie_secure() {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = sc.cookie_domain() {
        parts.push(format!("Domain={}", domain));
    }

    HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "clear");
        AppError::Internal
    })
}

/// Build the `Set-Cookie` that clears the browser 2FA challenge cookie.
///
/// Attributes mirror the ones [`crate::handler::oauth`] set on it (`Path=/`,
/// SameSite, Secure, Domain); a mismatch leaves the cookie in place.
///
/// # Errors
///
/// Returns `AppError::Internal` when the cookie cannot be encoded.
pub fn build_clear_totp_challenge_cookie(
    sc: &impl SessionCookieSource,
) -> Result<HeaderValue, AppError> {
    let mut parts = vec![
        format!("{}=", crate::config::TOTP_CHALLENGE_COOKIE),
        "Max-Age=0".to_string(),
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string(),
        "Path=/".to_string(),
        format!("SameSite={}", sc.cookie_same_site()),
        "HttpOnly".to_string(),
    ];
    if sc.cookie_secure() {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = sc.cookie_domain() {
        parts.push(format!("Domain={domain}"));
    }
    HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "totp_challenge_clear");
        AppError::Internal
    })
}

/// Build a CSRF cookie `Set-Cookie` header value, failing closed on invalid content.
///
/// # Errors
///
/// Returns `AppError::Internal` when the token contains characters that cannot
/// appear in a `Set-Cookie` value.
pub fn build_csrf_cookie(
    sc: &impl SessionCookieSource,
    csrf_token: &str,
) -> Result<HeaderValue, AppError> {
    if !valid_token_chars(csrf_token) {
        tracing::error!(event = "cookie_build_failed", kind = "csrf");
        return Err(AppError::Internal);
    }
    let mut parts = vec![
        format!("{CSRF_COOKIE_NAME}={}", csrf_token),
        format!("Path={}", sc.cookie_path()),
        // SameSite=Strict (stricter than session cookie — CSRF token warrants tighter policy).
        "SameSite=Strict".to_string(),
        // CRITICAL INVARIANT: NO HttpOnly here. Client JavaScript on the origin MUST be able
        // to read this cookie to inject its value into the `X-CSRF-Token` header (Double Submit Cookie pattern).
    ];
    if sc.cookie_secure() {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = sc.cookie_domain() {
        parts.push(format!("Domain={}", domain));
    }

    HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "csrf");
        AppError::Internal
    })
}

/// Build a `Set-Cookie` header value for the session cookie.
///
/// Unconditional `HttpOnly = true`.
///
/// # Errors
///
/// Returns `AppError::Internal` when the cookie name or token cannot be encoded.
pub fn set_session_cookie(
    sc: &impl SessionCookieSource,
    raw_id: &str,
) -> Result<HeaderValue, AppError> {
    build_session_cookie(sc, raw_id)
}

/// Build a `Set-Cookie` header that clears the session cookie.
///
/// # Errors
///
/// Returns `AppError::Internal` when the cookie name cannot be encoded.
pub fn clear_session_cookie(sc: &impl SessionCookieSource) -> Result<HeaderValue, AppError> {
    build_clear_cookie(sc)
}

/// Build a `Set-Cookie` header for the CSRF token.
///
/// INTENTIONALLY NOT HttpOnly so client scripts can read it for Double Submit Cookie CSRF defense.
///
/// # Errors
///
/// Returns `AppError::Internal` when the token cannot be encoded.
pub fn set_csrf_cookie(
    sc: &impl SessionCookieSource,
    csrf_token: &str,
) -> Result<HeaderValue, AppError> {
    build_csrf_cookie(sc, csrf_token)
}

/// Build a clear-CSRF cookie `Set-Cookie` header value, expiring the `csrf_token` cookie.
///
/// # Security Invariant
/// Clearing the CSRF cookie must strictly be associated with valid authenticated session
/// invalidation (e.g. successful logout where credentials were verified). Handlers must never
/// emit clear-cookie headers on unauthenticated or rejected requests.
///
/// # Errors
///
/// Returns `AppError::Internal` when the header value cannot be encoded.
pub fn build_clear_csrf_cookie(sc: &impl SessionCookieSource) -> Result<HeaderValue, AppError> {
    let mut parts = vec![
        format!("{CSRF_COOKIE_NAME}="),
        "Max-Age=0".to_string(),
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string(),
        format!("Path={}", sc.cookie_path()),
        "SameSite=Strict".to_string(),
    ];
    if sc.cookie_secure() {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = sc.cookie_domain() {
        parts.push(format!("Domain={}", domain));
    }

    HeaderValue::from_str(&parts.join("; ")).map_err(|_| {
        tracing::error!(event = "cookie_build_failed", kind = "clear_csrf");
        AppError::Internal
    })
}

/// Build a `Set-Cookie` header that clears the CSRF token cookie.
///
/// See [`build_clear_csrf_cookie`] for security invariants regarding authenticated logout.
///
/// # Errors
///
/// Returns `AppError::Internal` when the header value cannot be encoded.
pub fn clear_csrf_cookie(sc: &impl SessionCookieSource) -> Result<HeaderValue, AppError> {
    build_clear_csrf_cookie(sc)
}

/// Every `Cookie` header field joined in order with `"; "`.
///
/// RFC 7540 §8.1.2.5 lets a client or proxy split one cookie jar across
/// several `Cookie` fields; consumers must see their concatenation, not just
/// the first field. A field that is not valid header text is skipped, never
/// fatal.
pub(crate) fn joined_cookie_header(headers: &HeaderMap) -> Option<String> {
    let mut joined: Option<String> = None;
    for field in headers.get_all(http::header::COOKIE) {
        let Ok(field) = field.to_str() else {
            continue;
        };
        match joined {
            Some(ref mut buffer) => {
                buffer.push_str("; ");
                buffer.push_str(field);
            }
            None => joined = Some(field.to_owned()),
        }
    }
    joined
}

/// Outcome of resolving one cookie name from the joined `Cookie` header fields.
///
/// [`resolve_cookie`] returns this instead of an `Option` because `Ambiguous`
/// is deliberately distinct from `Absent`: a consumer that treats both as "no
/// cookie" can become fail-open, so security-sensitive callers must match on
/// `Ambiguous` explicitly instead of collapsing to `Option`.
#[derive(PartialEq, Eq)]
pub enum CookieResolution {
    /// No non-empty value for the requested cookie name was presented.
    Absent,
    /// Exactly one distinct non-empty value was presented.
    ///
    /// Identical duplicates collapse into this single value.
    Unique(String),
    /// Two or more distinct non-empty values were presented.
    ///
    /// No value can be chosen safely. Fail closed by rejecting or ignoring the
    /// request; never treat this as "no cookie was presented".
    Ambiguous,
}

// Manual `Debug`: `Unique` carries a live cookie value, which must never
// reach logs or traces.
impl std::fmt::Debug for CookieResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Unique(_) => f.write_str("Unique([redacted])"),
            Self::Ambiguous => f.write_str("Ambiguous"),
        }
    }
}

/// Collects distinct non-empty values for `name` in one cookie string.
///
/// Values keep presentation order; identical duplicates collapse, empty
/// values and pairs without `=` are skipped, and keys and values are trimmed.
/// Deduplication is a hash-set lookup so attacker-sized headers stay linear.
/// Returns `false` once more than `limit` distinct values are seen.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn collect_distinct_cookie_values<'a>(
    header: &'a str,
    name: &str,
    values: &mut Vec<&'a str>,
    seen: &mut HashSet<&'a str>,
    limit: usize,
) -> bool {
    for pair in header.split(';') {
        let Some((key, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if key.trim() != name {
            continue;
        }
        let value = value.trim();
        if value.is_empty() || !seen.insert(value) {
            continue;
        }
        if values.len() >= limit {
            return false;
        }
        values.push(value);
    }
    true
}

/// Distinct non-empty values for `name` in a joined cookie header, in order.
#[cfg(all(
    test,
    any(feature = "postgres", feature = "mysql", feature = "mongodb")
))]
fn distinct_cookie_values_in_str<'a>(joined: &'a str, name: &str) -> Vec<&'a str> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    collect_distinct_cookie_values(joined, name, &mut values, &mut seen, usize::MAX);
    values
}

/// Distinct non-empty values for `name` across every `Cookie` header field.
///
/// Fields that are not valid header text are skipped individually. Returns
/// `None` once more than `limit` distinct values are presented, before any
/// caller work fans out per value.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub(crate) fn distinct_cookie_values_bounded<'a>(
    headers: &'a HeaderMap,
    name: &str,
    limit: usize,
) -> Option<Vec<&'a str>> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    for field in headers.get_all(http::header::COOKIE) {
        let Ok(field) = field.to_str() else {
            continue;
        };
        if !collect_distinct_cookie_values(field, name, &mut values, &mut seen, limit) {
            return None;
        }
    }
    Some(values)
}

#[derive(Clone, Copy)]
enum CookieValueScan<'a> {
    Absent,
    Unique(&'a str),
    Ambiguous,
}

/// Scans one cookie string into its first value, stopping at the second
/// distinct non-empty value for `name`.
fn scan_cookie_field<'a>(field: &'a str, name: &str, first: &mut Option<&'a str>) -> bool {
    for pair in field.split(';') {
        let Some((key, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if key.trim() != name {
            continue;
        }
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match *first {
            None => *first = Some(value),
            Some(existing) if existing == value => {}
            Some(_) => return true,
        }
    }
    false
}

fn scan_cookie_str<'a>(joined: &'a str, name: &str) -> CookieValueScan<'a> {
    let mut first = None;
    if scan_cookie_field(joined, name, &mut first) {
        return CookieValueScan::Ambiguous;
    }
    first.map_or(CookieValueScan::Absent, CookieValueScan::Unique)
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
fn scan_cookie_headers<'a>(headers: &'a HeaderMap, name: &str) -> CookieValueScan<'a> {
    let mut first = None;
    for field in headers.get_all(http::header::COOKIE) {
        let Ok(field) = field.to_str() else {
            continue;
        };
        if scan_cookie_field(field, name, &mut first) {
            return CookieValueScan::Ambiguous;
        }
    }
    first.map_or(CookieValueScan::Absent, CookieValueScan::Unique)
}

/// Single non-empty value for `name` in a joined cookie header; `None` when
/// absent or when two distinct values conflict.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub(crate) fn unique_cookie_value_in_str<'a>(joined: &'a str, name: &str) -> Option<&'a str> {
    match scan_cookie_str(joined, name) {
        CookieValueScan::Unique(value) => Some(value),
        CookieValueScan::Absent | CookieValueScan::Ambiguous => None,
    }
}

/// Single non-empty value for `name` across every `Cookie` header field;
/// `None` when absent or when two distinct values conflict.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
pub(crate) fn unique_cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    match scan_cookie_headers(headers, name) {
        CookieValueScan::Unique(value) => Some(value),
        CookieValueScan::Absent | CookieValueScan::Ambiguous => None,
    }
}

fn resolution_from_scan(scan: CookieValueScan<'_>, name: &str) -> CookieResolution {
    match scan {
        CookieValueScan::Absent => CookieResolution::Absent,
        CookieValueScan::Unique(value) => CookieResolution::Unique(value.to_string()),
        CookieValueScan::Ambiguous => {
            tracing::warn!(event = "duplicate_cookie_rejected", cookie = %name);
            CookieResolution::Ambiguous
        }
    }
}

/// Resolve one cookie by name from every `Cookie` header field, tri-state.
///
/// Fields are joined in order with `"; "` (RFC 7540 §8.1.2.5 lets a client or
/// proxy split one cookie jar across several `Cookie` fields), then parsed as
/// one header. This is the single parsing authority for session, CSRF, and
/// OAuth state cookies.
///
/// # Fail-closed duplicate contract
///
/// - Empty values are ignored: `sid=` never shadows a real value.
/// - Identical duplicates count once and resolve to [`CookieResolution::Unique`].
/// - Two or more distinct non-empty values resolve to
///   [`CookieResolution::Ambiguous`], never to one of them, so a planted
///   duplicate can never shadow the real cookie. Parsing stops at the second
///   distinct value instead of collecting the whole header.
///
/// A conflict is reported with a warning that names the cookie only, never a
/// value. Callers that must fail closed on conflicts have to match on
/// [`CookieResolution::Ambiguous`] themselves; [`read_session_cookie`] is the
/// lossy wrapper that collapses it to `None`.
///
/// # Examples
///
/// ```
/// use http::{HeaderMap, HeaderValue};
/// use metal_auth::{CookieResolution, resolve_cookie};
///
/// let mut headers = HeaderMap::new();
/// headers.insert("cookie", HeaderValue::from_static("theme=dark; sid=abc123"));
/// assert_eq!(
///     resolve_cookie(&headers, "sid"),
///     CookieResolution::Unique("abc123".to_string())
/// );
/// assert_eq!(resolve_cookie(&headers, "missing"), CookieResolution::Absent);
///
/// let mut conflicting = HeaderMap::new();
/// conflicting.append("cookie", HeaderValue::from_static("sid=first"));
/// conflicting.append("cookie", HeaderValue::from_static("sid=second"));
/// assert_eq!(
///     resolve_cookie(&conflicting, "sid"),
///     CookieResolution::Ambiguous
/// );
/// ```
#[must_use]
pub fn resolve_cookie(headers: &HeaderMap, cookie_name: &str) -> CookieResolution {
    let Some(joined) = joined_cookie_header(headers) else {
        return CookieResolution::Absent;
    };
    resolution_from_scan(scan_cookie_str(&joined, cookie_name), cookie_name)
}

/// Lossy `Option` collapse of [`resolve_cookie`]: `Absent` and `Ambiguous`
/// both become `None`.
///
/// Kept for consumers whose only decision is "is there one usable value";
/// anything that must distinguish a conflicting cookie uses `resolve_cookie`.
pub(crate) fn read_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    match resolve_cookie(headers, cookie_name) {
        CookieResolution::Unique(value) => Some(value),
        CookieResolution::Absent | CookieResolution::Ambiguous => None,
    }
}

/// Extract a session cookie value from every `Cookie` header field.
///
/// Fields are joined in order, then resolved under the fail-closed duplicate
/// contract of [`resolve_cookie`].
///
/// This is the lossy `Option` wrapper: `None` collapses both
/// [`CookieResolution::Absent`] and [`CookieResolution::Ambiguous`]. Callers
/// whose decision must fail closed on conflicting duplicates (authentication,
/// revocation) must call [`resolve_cookie`] and handle
/// [`CookieResolution::Ambiguous`] explicitly.
pub fn read_session_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    read_cookie(headers, cookie_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderValue;

    fn test_config() -> Config {
        Config {
            database_url: "postgres://localhost/test".into(),
            backend: crate::config::DatabaseBackend::Postgres,
            mongo: None,
            port: 3000,
            allowed_origins: vec!["https://app.example.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_headers: vec!["Authorization".into(), "Content-Type".into()],
            max_connections: 5,
            min_connections: 1,
            base_url: "https://example.com".into(),
            email_dispatch_timeout: std::time::Duration::from_secs(10),
            async_email_dispatch: true,
            outbox_poll_interval: std::time::Duration::from_millis(
                crate::config::DEFAULT_OUTBOX_POLL_INTERVAL_MS,
            ),
            outbox_batch_size: crate::config::DEFAULT_OUTBOX_BATCH_SIZE,
            outbox_max_retries: crate::config::DEFAULT_OUTBOX_MAX_RETRIES,
            outbox_initial_backoff: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_INITIAL_BACKOFF_SECS,
            ),
            outbox_max_backoff: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_MAX_BACKOFF_SECS,
            ),
            outbox_sent_retention: std::time::Duration::from_secs(
                crate::config::DEFAULT_OUTBOX_SENT_RETENTION_SECS,
            ),
            session: SessionConfig::default(),
            rate_limit: crate::config::RateLimitConfig::default(),
            oauth: crate::config::OAuthConfig::default(),
            totp: crate::config::TotpConfig::default(),
            auth: Default::default(),
            trust_proxy_hops: 0,
        }
    }

    #[test]
    fn test_cookie_flags() {
        let cfg = test_config();
        let cookie = set_session_cookie(&cfg, "rawtoken123").expect("hex token encodes");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.contains("sid=rawtoken123"));
        assert!(s.contains("HttpOnly"));
        assert!(s.contains("Secure"));
        assert!(s.contains("SameSite=Lax"));
        assert!(s.contains("Path=/"));
        assert!(s.contains(&format!("Max-Age={}", cfg.session.absolute_lifetime_secs)));
        assert_eq!(
            s.matches("HttpOnly").count(),
            1,
            "HttpOnly must occur exactly once"
        );

        // SessionConfig subset builds the identical value
        let cookie2 = set_session_cookie(&cfg.session, "rawtoken123").expect("hex token encodes");
        assert_eq!(cookie, cookie2);
    }

    #[test]
    fn clear_totp_challenge_cookie_expires_at_root_scope() {
        let cfg = test_config();
        let cookie = build_clear_totp_challenge_cookie(&cfg.session).expect("encodes");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.starts_with("totp_challenge=;"), "{s}");
        assert!(s.contains("Max-Age=0"));
        assert!(s.contains("Path=/"));
        assert!(s.contains("HttpOnly"));
        assert!(s.contains("Secure"));
    }

    #[test]
    fn test_cookie_domain_and_insecure_option() {
        let sc = SessionConfig {
            cookie_domain: Some("auth.example.com".into()),
            cookie_secure: false,
            ..Default::default()
        };
        let cookie = set_session_cookie(&sc, "rawtoken123").expect("hex token encodes");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.contains("Domain=auth.example.com"));
        assert!(!s.contains("Secure"));
        assert!(s.contains("HttpOnly"));
    }

    #[test]
    fn rejects_token_with_crlf() {
        let cfg = test_config();
        assert!(set_session_cookie(&cfg, "abc\r\nSet-Cookie: x=y").is_err());
        assert!(set_csrf_cookie(&cfg, "tok\nen").is_err());
        assert!(build_session_cookie(&cfg, "non-ascii-tökën").is_err());
    }

    #[test]
    fn rejects_cookie_name_with_separator() {
        let sc = SessionConfig {
            cookie_name: "bad;name".into(),
            ..Default::default()
        };
        assert!(set_session_cookie(&sc, "rawtoken123").is_err());
        assert!(clear_session_cookie(&sc).is_err());
    }

    #[test]
    fn rejects_token_with_semicolon() {
        let cfg = test_config();
        assert!(set_session_cookie(&cfg, "abc;HttpOnly").is_err());
        assert!(set_csrf_cookie(&cfg, "tok;en").is_err());
    }

    #[test]
    fn rejects_non_cookie_octet_delimiters() {
        let cfg = test_config();
        for token in ["ab\"cd", "ab,cd", "ab\\cd"] {
            assert!(set_session_cookie(&cfg, token).is_err(), "{token}");
            assert!(set_csrf_cookie(&cfg, token).is_err(), "{token}");
        }
    }

    #[test]
    fn rejects_cookie_name_with_rfc6265_separators() {
        // `'` is a valid RFC 6265 tchar, so it is intentionally absent here.
        for name in [
            "a/b", "a:b", "a\"b", "a(b)", "a)b", "a,b", "a=b", "a b", "a@b", "a[b]", "a]b", "a{b}",
            "a}b", "a?b", "a\\b", "a<b", "a>b",
        ] {
            let sc = SessionConfig {
                cookie_name: name.into(),
                ..Default::default()
            };
            assert!(set_session_cookie(&sc, "rawtoken123").is_err(), "{name}");
            assert!(clear_session_cookie(&sc).is_err(), "{name}");
        }
    }

    #[test]
    fn test_clear_cookie() {
        let cfg = test_config();
        let cookie = clear_session_cookie(&cfg).expect("static parts encode");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.contains("sid="));
        assert!(s.contains("Max-Age=0"));
        assert!(s.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(s.contains("HttpOnly"));
        assert!(s.contains("Path=/"));
    }

    #[test]
    fn test_csrf_cookie_not_httponly() {
        let cfg = test_config();
        let cookie = set_csrf_cookie(&cfg, "csrftoken456").expect("hex token encodes");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.contains("csrf_token=csrftoken456"));
        assert!(!s.contains("HttpOnly"), "CSRF cookie must NOT be HttpOnly");
        assert!(s.contains("SameSite=Strict"));
        assert!(s.contains("Secure"));
        assert!(s.contains("Path=/"));

        let cookie2 = set_csrf_cookie(&cfg.session, "csrftoken456").expect("hex token encodes");
        assert_eq!(cookie, cookie2);
    }

    #[test]
    fn csrf_builders_use_the_csrf_cookie_constant() {
        let cfg = test_config();
        let set = set_csrf_cookie(&cfg, "tok123").expect("hex token encodes");
        let clear = clear_csrf_cookie(&cfg).expect("clear csrf cookie encodes");
        let prefix = format!("{CSRF_COOKIE_NAME}=");
        assert!(set.to_str().unwrap().starts_with(&prefix));
        assert!(clear.to_str().unwrap().starts_with(&prefix));
    }

    #[test]
    fn test_clear_csrf_cookie() {
        let cfg = test_config();
        let cookie = clear_csrf_cookie(&cfg).expect("clear csrf cookie encodes");
        let s = cookie.to_str().expect("valid ascii");

        assert!(s.contains("csrf_token="));
        assert!(s.contains("Max-Age=0"));
        assert!(s.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(s.contains("SameSite=Strict"));
        assert!(s.contains("Path=/"));
        assert!(s.contains("Secure"));
        assert!(
            !s.contains("HttpOnly"),
            "Clear CSRF cookie must not be HttpOnly"
        );

        let cookie2 = clear_csrf_cookie(&cfg.session).expect("clear csrf cookie encodes");
        assert_eq!(cookie, cookie2);
    }

    #[test]
    fn test_read_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_static("theme=dark; sid=abc123xyz; lang=en"),
        );

        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("abc123xyz".to_string())
        );
        assert_eq!(
            read_session_cookie(&headers, "theme"),
            Some("dark".to_string())
        );
        assert_eq!(read_session_cookie(&headers, "nonexistent"), None);
    }

    #[test]
    fn test_read_session_cookie_empty_or_missing() {
        let headers = HeaderMap::new();
        assert_eq!(read_session_cookie(&headers, "sid"), None);

        let mut headers2 = HeaderMap::new();
        headers2.insert("cookie", HeaderValue::from_static("sid=; other=val"));
        assert_eq!(read_session_cookie(&headers2, "sid"), None);
    }

    #[test]
    fn ignores_name_prefix_and_keeps_equals_in_value() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_static("sid2=wrong; sid=right; tok=a=b=c"),
        );
        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("right".to_string())
        );
        assert_eq!(
            read_session_cookie(&headers, "tok"),
            Some("a=b=c".to_string())
        );
    }

    fn append_cookie(headers: &mut HeaderMap, field: &'static str) {
        headers.append(http::header::COOKIE, HeaderValue::from_static(field));
    }

    #[test]
    fn joins_cookie_fields_in_order() {
        let mut headers = HeaderMap::new();
        assert_eq!(joined_cookie_header(&headers), None);

        append_cookie(&mut headers, "a=1");
        append_cookie(&mut headers, "b=2; c=3");
        assert_eq!(
            joined_cookie_header(&headers).as_deref(),
            Some("a=1; b=2; c=3")
        );
    }

    #[test]
    fn reads_cookie_from_later_header_field() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "theme=dark");
        append_cookie(&mut headers, "sid=from_second");
        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("from_second".to_string())
        );
    }

    #[test]
    fn duplicate_identical_values_resolve() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "sid=same; theme=dark");
        append_cookie(&mut headers, "sid=same");
        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("same".to_string())
        );
    }

    #[test]
    fn duplicate_distinct_values_fail_closed_within_one_field() {
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("sid=first; sid=second"));
        assert_eq!(read_session_cookie(&headers, "sid"), None);
    }

    #[test]
    fn duplicate_distinct_values_fail_closed_across_fields() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "sid=first");
        append_cookie(&mut headers, "sid=second");
        assert_eq!(read_session_cookie(&headers, "sid"), None);
    }

    #[test]
    fn empty_values_never_shadow_a_real_one() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "sid=; sid=real");
        append_cookie(&mut headers, "sid=");
        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("real".to_string())
        );

        let mut only_empty = HeaderMap::new();
        append_cookie(&mut only_empty, "sid=; sid=");
        assert_eq!(read_session_cookie(&only_empty, "sid"), None);
    }

    #[test]
    fn skips_non_utf8_cookie_field() {
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"sid=\x80\x81").expect("obs-text is a valid header value"),
        );
        append_cookie(&mut headers, "sid=good");
        assert_eq!(
            read_session_cookie(&headers, "sid"),
            Some("good".to_string())
        );
    }

    #[test]
    fn tri_state_absent_without_a_matching_cookie() {
        let headers = HeaderMap::new();
        assert_eq!(resolve_cookie(&headers, "sid"), CookieResolution::Absent);

        let mut other = HeaderMap::new();
        other.insert("cookie", HeaderValue::from_static("theme=dark"));
        assert_eq!(resolve_cookie(&other, "sid"), CookieResolution::Absent);
    }

    #[test]
    fn tri_state_absent_for_empty_values_only() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "sid=; sid=");
        assert_eq!(resolve_cookie(&headers, "sid"), CookieResolution::Absent);
    }

    #[test]
    fn tri_state_unique_for_one_value_and_identical_duplicates() {
        let mut single = HeaderMap::new();
        append_cookie(&mut single, "sid=only");
        assert_eq!(
            resolve_cookie(&single, "sid"),
            CookieResolution::Unique("only".to_string())
        );

        let mut identical = HeaderMap::new();
        append_cookie(&mut identical, "sid=same");
        append_cookie(&mut identical, "sid=same");
        assert_eq!(
            resolve_cookie(&identical, "sid"),
            CookieResolution::Unique("same".to_string())
        );
    }

    #[test]
    fn tri_state_ambiguous_for_distinct_values_within_one_field() {
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("sid=first; sid=second"));
        assert_eq!(resolve_cookie(&headers, "sid"), CookieResolution::Ambiguous);
    }

    #[test]
    fn tri_state_ambiguous_for_distinct_values_across_fields() {
        let mut headers = HeaderMap::new();
        append_cookie(&mut headers, "sid=first");
        append_cookie(&mut headers, "sid=second");
        assert_eq!(resolve_cookie(&headers, "sid"), CookieResolution::Ambiguous);
    }

    #[test]
    fn debug_redacts_unique_cookie_value() {
        let rendered = format!("{:?}", CookieResolution::Unique("secret-token".to_string()));
        assert!(!rendered.contains("secret-token"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");

        assert_eq!(format!("{:?}", CookieResolution::Absent), "Absent");
        assert_eq!(format!("{:?}", CookieResolution::Ambiguous), "Ambiguous");
    }

    #[test]
    fn tri_state_skips_non_utf8_cookie_field() {
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"sid=\x80\x81").expect("obs-text is a valid header value"),
        );
        append_cookie(&mut headers, "sid=good");
        assert_eq!(
            resolve_cookie(&headers, "sid"),
            CookieResolution::Unique("good".to_string())
        );
    }

    #[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
    #[test]
    fn distinct_values_in_str_keeps_order_and_collapses_duplicates() {
        assert_eq!(
            distinct_cookie_values_in_str(
                "sid= b ; sid=; bare; sid=a=b; other=x; sid=b; sid = a=b ",
                "sid",
            ),
            vec!["b", "a=b"]
        );
        assert_eq!(
            distinct_cookie_values_in_str("sid=; other=x", "sid"),
            Vec::<&str>::new()
        );
        assert_eq!(
            distinct_cookie_values_in_str("other=x", "sid"),
            Vec::<&str>::new()
        );
    }

    #[cfg(any(feature = "postgres", feature = "mysql", feature = "mongodb"))]
    #[test]
    fn bounded_distinct_values_accepts_limit_and_rejects_one_over() {
        let values = ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"];
        let at_limit = format!(
            "sid=; {}; sid=; sid=v0; sid=v0",
            values
                .iter()
                .map(|value| format!("sid={value}"))
                .collect::<Vec<_>>()
                .join("; ")
        );
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_str(&at_limit).expect("cookie header"),
        );
        assert_eq!(
            distinct_cookie_values_bounded(&headers, "sid", values.len()),
            Some(values.to_vec()),
            "empty and identical duplicate values must not count toward the limit"
        );

        let mut over_limit = HeaderMap::new();
        over_limit.append(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("{at_limit}; sid=v8")).expect("cookie header"),
        );
        assert_eq!(
            distinct_cookie_values_bounded(&over_limit, "sid", values.len()),
            None,
            "one distinct value over the limit must be rejected"
        );
    }

    #[test]
    fn tri_state_ambiguous_on_large_header_with_many_distinct_values() {
        let mut headers = HeaderMap::new();
        let many = (0..10_000)
            .map(|i| format!("sid=value-{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_str(&many).expect("large cookie header"),
        );
        assert_eq!(resolve_cookie(&headers, "sid"), CookieResolution::Ambiguous);
    }

    #[test]
    fn tri_state_unique_for_many_identical_duplicate_values() {
        let mut headers = HeaderMap::new();
        let identical = vec!["sid=same"; 10_000].join("; ");
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_str(&identical).expect("large duplicate cookie header"),
        );
        assert_eq!(
            resolve_cookie(&headers, "sid"),
            CookieResolution::Unique("same".to_string())
        );
    }
}
