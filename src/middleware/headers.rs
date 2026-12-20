//! ASVS L1 security headers middleware.

use axum::{
    body::Body,
    http::{HeaderValue, Request, Response, header},
    middleware::Next,
};

/// Framework-neutral OWASP ASVS Level 1 security headers and auth route cache controls.
pub fn apply_security_headers(method: &http::Method, path: &str, headers: &mut http::HeaderMap) {
    let is_options = method == http::Method::OPTIONS;
    let is_auth_route = path == "/auth"
        || path.starts_with("/auth/")
        || path == "/session"
        || path.starts_with("/session/")
        || path == "/api/auth"
        || path.starts_with("/api/auth/");

    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'"),
        );
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );

    if is_auth_route && !is_options {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
}

/// Middleware injecting OWASP ASVS Level 1 security headers and auth route cache controls.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let mut res = next.run(req).await;
    apply_security_headers(&method, &path, res.headers_mut());
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        http::{Method, Request, StatusCode},
        middleware::from_fn,
        routing::{get, post},
    };
    use tower::ServiceExt;

    fn build_test_router() -> Router {
        Router::new()
            .route("/auth/login", post(|| async { StatusCode::OK }))
            .route(
                "/auth/login",
                axum::routing::options(|| async { StatusCode::NO_CONTENT }),
            )
            .route("/public/data", get(|| async { StatusCode::OK }))
            .layer(from_fn(security_headers_middleware))
    }

    #[tokio::test]
    async fn test_asvs_l1_headers_present_on_all_responses() {
        let app = build_test_router();
        let req = Request::builder()
            .uri("/public/data")
            .body(Body::empty())
            .unwrap();

        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let h = res.headers();
        assert_eq!(
            h.get(header::STRICT_TRANSPORT_SECURITY).unwrap(),
            "max-age=63072000; includeSubDomains; preload"
        );
        assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            h.get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'"
        );
        assert_eq!(
            h.get(header::REFERRER_POLICY).unwrap(),
            "strict-origin-when-cross-origin"
        );
        assert!(h.get(header::CACHE_CONTROL).is_none());
        assert!(h.get(header::PRAGMA).is_none());
    }

    #[tokio::test]
    async fn test_cache_control_and_pragma_injected_on_non_options_auth_routes() {
        let app = build_test_router();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/auth/login")
            .body(Body::empty())
            .unwrap();

        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let h = res.headers();
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(h.get(header::PRAGMA).unwrap(), "no-cache");
    }

    #[tokio::test]
    async fn test_options_cors_preflight_on_auth_route_skips_cache_control_no_store() {
        let app = build_test_router();
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/auth/login")
            .body(Body::empty())
            .unwrap();

        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        let h = res.headers();
        assert_eq!(
            h.get(header::STRICT_TRANSPORT_SECURITY).unwrap(),
            "max-age=63072000; includeSubDomains; preload"
        );
        assert!(h.get(header::CACHE_CONTROL).is_none());
        assert!(h.get(header::PRAGMA).is_none());
    }

    #[tokio::test]
    async fn test_cache_control_on_api_auth_alias_with_segment_guard() {
        let app = Router::new()
            .route("/api/auth/oauth/accounts", get(|| async { StatusCode::OK }))
            .route("/api/authorize", get(|| async { StatusCode::OK }))
            .layer(from_fn(security_headers_middleware));

        let req = Request::builder()
            .uri("/api/auth/oauth/accounts")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(res.headers().get(header::PRAGMA).unwrap(), "no-cache");

        let req = Request::builder()
            .uri("/api/authorize")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert!(res.headers().get(header::CACHE_CONTROL).is_none());
    }

    #[tokio::test]
    async fn test_preserves_custom_downstream_csp() {
        let app = Router::new()
            .route(
                "/custom-csp",
                get(|| async {
                    (
                        [(
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; frame-ancestors 'none'",
                        )],
                        StatusCode::OK,
                    )
                }),
            )
            .layer(from_fn(security_headers_middleware));

        let req = Request::builder()
            .uri("/custom-csp")
            .body(Body::empty())
            .unwrap();

        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'none'; frame-ancestors 'none'"
        );
        assert_eq!(
            res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
    }

    #[tokio::test]
    async fn test_exact_path_segment_matching_avoids_spurious_cache_control() {
        let app = Router::new()
            .route("/authors", get(|| async { StatusCode::OK }))
            .route("/session-recording", get(|| async { StatusCode::OK }))
            .route("/auth", get(|| async { StatusCode::OK }))
            .route("/session", get(|| async { StatusCode::OK }))
            .layer(from_fn(security_headers_middleware));

        for path in ["/authors", "/session-recording"] {
            let req = Request::builder().uri(path).body(Body::empty()).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert!(
                res.headers().get(header::CACHE_CONTROL).is_none(),
                "path {path} must not receive Cache-Control"
            );
        }

        for path in ["/auth", "/session"] {
            let req = Request::builder().uri(path).body(Body::empty()).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store",
                "path {path} must receive Cache-Control: no-store"
            );
        }
    }
}
