use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use metal_auth::{
    AppError,
    error::ErrorCode,
    handler::{HttpReply, RequestContext},
    middleware::headers::apply_security_headers,
};
use serde::Serialize;

#[derive(Serialize)]
struct SamplePayload<'a> {
    ok: bool,
    message: &'a str,
}

#[test]
fn request_context_preserves_headers_and_peer() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("metal-test/1.0"),
    );
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

    let ctx = RequestContext::new(headers.clone(), Some(peer));
    assert_eq!(ctx.peer, Some(peer));
    assert_eq!(
        ctx.headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        Some("metal-test/1.0")
    );

    let ctx_no_peer = RequestContext::new(headers, None);
    assert!(ctx_no_peer.peer.is_none());
}

#[test]
fn http_reply_builders_set_status_headers_and_body() {
    let empty = HttpReply::empty(StatusCode::NO_CONTENT);
    assert_eq!(empty.status, StatusCode::NO_CONTENT);
    assert!(empty.headers.is_empty());
    assert!(empty.body.is_empty());

    let json_reply = HttpReply::json(
        StatusCode::OK,
        &SamplePayload {
            ok: true,
            message: "created",
        },
    )
    .expect("json serialization");
    assert_eq!(json_reply.status, StatusCode::OK);
    assert!(
        json_reply
            .headers
            .iter()
            .any(|(k, v)| { k == header::CONTENT_TYPE && v == "application/json" })
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_reply.body).expect("valid json body");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["message"], "created");

    let with_hdr =
        json_reply.with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    assert!(
        with_hdr
            .headers
            .iter()
            .any(|(k, v)| { k == header::CACHE_CONTROL && v == "no-store" })
    );

    let redirect = HttpReply::redirect(
        StatusCode::FOUND,
        HeaderValue::from_static("https://example.com/next"),
    );
    assert_eq!(redirect.status, StatusCode::FOUND);
    assert!(
        redirect
            .headers
            .iter()
            .any(|(k, v)| { k == header::LOCATION && v == "https://example.com/next" })
    );
    assert!(redirect.body.is_empty());
}

#[test]
fn app_error_into_http_reply_renders_status_headers_and_envelope() {
    let rate_limited = AppError::RateLimitExceededWithRetry(42).into_http_reply();
    assert_eq!(rate_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rate_limited.body.code, ErrorCode::RateLimitExceeded);
    assert!(
        rate_limited
            .headers
            .iter()
            .any(|(k, v)| { k == header::RETRY_AFTER && v == "42" })
    );

    let unauthorized = AppError::Unauthenticated.into_http_reply();
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthorized.body.code, ErrorCode::Unauthenticated);
    assert!(unauthorized.headers.is_empty());

    let internal = AppError::Internal.into_http_reply();
    assert_eq!(internal.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(internal.body.code, ErrorCode::InternalError);
    assert!(internal.headers.is_empty());
}

#[test]
fn apply_security_headers_sets_baseline_and_no_store_on_auth_paths() {
    let mut headers = HeaderMap::new();
    apply_security_headers(&Method::POST, "/auth/login", &mut headers);

    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}
