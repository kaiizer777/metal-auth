use metal_auth::{OAuthUserInfo, UserInfo};

#[test]
fn user_info_and_alias_field_parity() {
    let info: OAuthUserInfo = UserInfo {
        provider_id: "google".to_string(),
        provider_user_id: "sub-123456".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        name: Some("Alice".to_string()),
        avatar_url: Some("https://cdn.example.com/alice.png".to_string()),
    };

    assert_eq!(info.provider_id, "google");
    assert_eq!(info.provider_user_id, "sub-123456");
    assert_eq!(info.email.as_deref(), Some("alice@example.com"));
    assert!(info.email_verified);
    assert_eq!(info.name.as_deref(), Some("Alice"));
    assert_eq!(
        info.avatar_url.as_deref(),
        Some("https://cdn.example.com/alice.png")
    );
}

#[test]
fn user_info_serde_round_trip_with_some_and_none_fields() {
    let with_email = UserInfo {
        provider_id: "github".to_string(),
        provider_user_id: "98765".to_string(),
        email: Some("bob@example.com".to_string()),
        email_verified: true,
        name: Some("Bob".to_string()),
        avatar_url: None,
    };

    let json = serde_json::to_string(&with_email).expect("serialize UserInfo with email");
    let decoded: UserInfo = serde_json::from_str(&json).expect("deserialize UserInfo with email");
    assert_eq!(decoded, with_email);

    let without_email = UserInfo {
        provider_id: "x".to_string(),
        provider_user_id: "x-user-42".to_string(),
        email: None,
        email_verified: false,
        name: None,
        avatar_url: None,
    };

    let json_none =
        serde_json::to_string(&without_email).expect("serialize UserInfo without email");
    let decoded_none: UserInfo =
        serde_json::from_str(&json_none).expect("deserialize UserInfo without email");
    assert_eq!(decoded_none, without_email);
    assert!(decoded_none.email.is_none());
    assert!(!decoded_none.email_verified);
}
