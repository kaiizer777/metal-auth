use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use metal_auth::{
    AppError, OAuthStatePayload, build_clear_state_cookie_for_provider,
    build_state_cookie_for_provider, create_state_cookie_value, generate_state_token,
    validate_state,
};
use uuid::Uuid;

fn test_secret() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

fn sample_payload(provider_id: &str, expires_at: chrono::DateTime<Utc>) -> OAuthStatePayload {
    OAuthStatePayload {
        token: generate_state_token(),
        provider_id: provider_id.to_string(),
        code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string(),
        redirect_url: Some("/dashboard".to_string()),
        expires_at,
        user_id: Some(Uuid::new_v4()),
        session_hash: Some("deadbeef".to_string()),
    }
}

#[test]
fn state_token_length_and_uniqueness() {
    let t1 = generate_state_token();
    let t2 = generate_state_token();

    assert_eq!(t1.len(), 43);
    assert_eq!(t2.len(), 43);
    assert!(!t1.contains('='));
    assert!(
        t1.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_ne!(t1, t2);
}

#[test]
fn state_cookie_round_trip_preserves_payload() {
    let secret = test_secret();
    let payload = sample_payload("google", Utc::now() + Duration::minutes(5));
    let cookie = create_state_cookie_value(&payload, &secret).expect("create state cookie");

    let decoded =
        validate_state(&cookie, &payload.token, "google", &secret).expect("validate state");

    assert_eq!(decoded.token, payload.token);
    assert_eq!(decoded.provider_id, "google");
    assert_eq!(decoded.code_verifier, payload.code_verifier);
    assert_eq!(decoded.redirect_url, payload.redirect_url);
    assert_eq!(decoded.user_id, payload.user_id);
    assert_eq!(decoded.session_hash, payload.session_hash);
    assert_eq!(
        decoded.expires_at.timestamp(),
        payload.expires_at.timestamp()
    );
}

#[test]
fn validate_state_rejects_tampered_payload_and_signature() {
    let secret = test_secret();
    let payload = sample_payload("github", Utc::now() + Duration::minutes(5));
    let cookie = create_state_cookie_value(&payload, &secret).expect("create state cookie");
    let (payload_b64, sig_b64) = cookie.split_once('.').expect("dot separator");

    // Tampered payload keeping original HMAC
    let mut forged = payload.clone();
    forged.provider_id = "google".to_string();
    let forged_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("serialize"));
    let tampered_payload_cookie = format!("{forged_b64}.{sig_b64}");
    assert!(matches!(
        validate_state(&tampered_payload_cookie, &payload.token, "google", &secret),
        Err(AppError::OAuthStateInvalid)
    ));

    // Same-length tampered signature
    let mut sig_bytes = sig_b64.as_bytes().to_vec();
    sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered_sig = String::from_utf8(sig_bytes).expect("ascii");
    let tampered_sig_cookie = format!("{payload_b64}.{tampered_sig}");
    assert!(matches!(
        validate_state(&tampered_sig_cookie, &payload.token, "github", &secret),
        Err(AppError::OAuthStateInvalid)
    ));

    // Wrong-length signature and malformed cookie formats
    assert!(matches!(
        validate_state(
            &format!("{payload_b64}.short"),
            &payload.token,
            "github",
            &secret
        ),
        Err(AppError::OAuthStateInvalid)
    ));
    assert!(matches!(
        validate_state(payload_b64, &payload.token, "github", &secret),
        Err(AppError::OAuthStateInvalid)
    ));
    assert!(matches!(
        validate_state(
            &format!("{cookie}.extra"),
            &payload.token,
            "github",
            &secret
        ),
        Err(AppError::OAuthStateInvalid)
    ));
}

#[test]
fn validate_state_rejects_wrong_secret_token_expiry_and_provider() {
    let secret = test_secret();
    let other_secret = test_secret();
    let payload = sample_payload("google", Utc::now() + Duration::minutes(5));
    let cookie = create_state_cookie_value(&payload, &secret).expect("create state cookie");

    // Wrong secret & empty secret
    assert!(matches!(
        validate_state(&cookie, &payload.token, "google", &other_secret),
        Err(AppError::OAuthStateInvalid)
    ));
    assert!(matches!(
        validate_state(&cookie, &payload.token, "google", &Vec::new()),
        Err(AppError::OAuthStateInvalid)
    ));

    // Mismatched query state (same-length and different-length)
    let mut token_bytes = payload.token.as_bytes().to_vec();
    token_bytes[0] = if token_bytes[0] == b'A' { b'B' } else { b'A' };
    let same_len_wrong_token = String::from_utf8(token_bytes).expect("ascii");
    assert!(matches!(
        validate_state(&cookie, &same_len_wrong_token, "google", &secret),
        Err(AppError::OAuthStateInvalid)
    ));
    assert!(matches!(
        validate_state(&cookie, "short", "google", &secret),
        Err(AppError::OAuthStateInvalid)
    ));

    // Wrong provider
    assert!(matches!(
        validate_state(&cookie, &payload.token, "github", &secret),
        Err(AppError::OAuthStateInvalid)
    ));

    // Expired payload
    let expired_payload = sample_payload("google", Utc::now() - Duration::seconds(2));
    let expired_cookie =
        create_state_cookie_value(&expired_payload, &secret).expect("create expired cookie");
    assert!(matches!(
        validate_state(&expired_cookie, &expired_payload.token, "google", &secret),
        Err(AppError::OAuthStateInvalid)
    ));
}

#[test]
fn state_and_clear_cookie_attributes() {
    let clear_google = build_clear_state_cookie_for_provider("oauth_state", "/", true, "google");
    assert!(clear_google.contains("oauth_state=;"));
    assert!(clear_google.contains("Path=/"));
    assert!(clear_google.contains("Max-Age=0"));
    assert!(clear_google.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
    assert!(clear_google.contains("HttpOnly"));
    assert!(clear_google.contains("SameSite=Lax"));
    assert!(clear_google.contains("; Secure"));

    let clear_apple_secure =
        build_clear_state_cookie_for_provider("oauth_state", "/auth", true, "apple");
    assert!(clear_apple_secure.contains("Max-Age=0"));
    assert!(clear_apple_secure.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
    assert!(clear_apple_secure.contains("HttpOnly"));
    assert!(clear_apple_secure.contains("SameSite=None"));
    assert!(clear_apple_secure.contains("; Secure"));

    let clear_apple_insecure =
        build_clear_state_cookie_for_provider("oauth_state", "/", false, "apple");
    assert!(clear_apple_insecure.contains("SameSite=Lax"));
    assert!(!clear_apple_insecure.contains("; Secure"));

    let set_apple = build_state_cookie_for_provider("oauth_state", "val", "/", 600, true, "apple");
    assert!(set_apple.contains("oauth_state=val"));
    assert!(set_apple.contains("Max-Age=600"));
    assert!(set_apple.contains("SameSite=None; Secure"));
}
