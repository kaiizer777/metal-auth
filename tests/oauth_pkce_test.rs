use metal_auth::{compute_challenge, generate_pkce, verify_pkce};

fn is_unpadded_base64url(s: &str) -> bool {
    !s.contains('=')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[test]
fn generate_pkce_format_and_uniqueness() {
    let first = generate_pkce().expect("generate first pkce");
    let second = generate_pkce().expect("generate second pkce");

    assert_eq!(first.method, "S256");
    assert_eq!(first.verifier.len(), 43);
    assert_eq!(first.challenge.len(), 43);
    assert!(is_unpadded_base64url(&first.verifier));
    assert!(is_unpadded_base64url(&first.challenge));
    assert_ne!(first.verifier, second.verifier);
    assert_ne!(first.challenge, second.challenge);
    assert_eq!(compute_challenge(&first.verifier), first.challenge);
    assert!(verify_pkce(&first.verifier, &first.challenge));
}

#[test]
fn rfc7636_appendix_b_golden_vector() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    assert_eq!(compute_challenge(verifier), expected_challenge);
    assert!(verify_pkce(verifier, expected_challenge));
}

#[test]
fn verify_pkce_rejects_mismatched_and_malformed_inputs() {
    let pkce = generate_pkce().expect("generate pkce");

    // Same-length tampered challenge
    let mut bytes = pkce.challenge.as_bytes().to_vec();
    bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered_same_len = String::from_utf8(bytes).expect("valid ascii");
    assert!(!verify_pkce(&pkce.verifier, &tampered_same_len));

    // Wrong-length challenge and verifier
    assert!(!verify_pkce(&pkce.verifier, "short"));
    assert!(!verify_pkce("wrong-verifier", &pkce.challenge));
    assert!(!verify_pkce("", &pkce.challenge));
    assert!(!verify_pkce(&pkce.verifier, ""));
}

#[test]
fn debug_redacts_verifier() {
    let pkce = generate_pkce().expect("generate pkce");
    let debug = format!("{pkce:?}");

    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&pkce.verifier));
    assert!(debug.contains(&pkce.challenge));
    assert!(debug.contains("S256"));
}
