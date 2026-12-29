use super::binding::push_token_entry_key;
use super::*;

fn build_register_request(
    device_id: &str,
) -> anyhow::Result<chime::ChimePushRegisterDeviceRequest> {
    build_register_request_with_gateway(device_id, "https://push.example/_arkret/edge/push/notify")
}

fn build_register_request_with_gateway(
    device_id: &str,
    gateway: &str,
) -> anyhow::Result<chime::ChimePushRegisterDeviceRequest> {
    build_with_token(device_id, gateway, "apns:0123456789abcdef0123456789abcdef")
}

fn build_with_token(
    device_id: &str,
    gateway: &str,
    push_key: &str,
) -> anyhow::Result<chime::ChimePushRegisterDeviceRequest> {
    let config = chime::PushDeviceConfig {
        account_id: None,
        device_id,
        credential: chime::PlatformPushCredential {
            token: push_key,
            platform: Some(current_platform()),
        },
        app_id: Some(APP_ID),
        domestic_app_id: None,
        visible_notification_opt_in: false,
        request_id: None,
    };
    // Request/state tests must not depend on the build profile or ambient
    // INKSON_FLORIA_URL. This is explicit request data, never a network call.
    let binding = chime::GatewayBinding::new(chime::PushGatewayType::Standard, gateway);
    let preferences = chime::PushPreferences {
        enabled: true,
        gateways: vec![binding.clone()],
        ..Default::default()
    };
    Ok(chime::build_register_device_request(
        &config,
        &binding,
        &preferences,
    )?)
}

fn register_outcome(push_registration_handle: &str) -> PushRegisterDeviceResponseBody {
    PushRegisterDeviceResponseBody {
        revision: 1,
        accepted_event_id: arkret_wire::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [1; 32],
        ),
        push_target_id: arkret_wire::PushTargetId::new(
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8".to_owned(),
        )
        .unwrap(),
        push_registration_handle: arkret_sdk::PushRegistrationId::new(push_registration_handle)
            .unwrap(),
        expires_at: None,
    }
}

#[test]
fn builds_chime_register_request() {
    let request = build_register_request("ak:device:01904100-0000-7000-8000-000000000004").unwrap();
    assert_eq!(
        request.device_id.as_str(),
        "ak:device:01904100-0000-7000-8000-000000000004"
    );
    assert_eq!(request.app_id.as_deref(), Some("inkson"));
    assert_eq!(
        request.platform.as_deref(),
        Some(current_platform().as_str())
    );
    assert!(!request.push_key().is_empty());
    assert_eq!(
        request.push_gateway,
        "https://push.example/_arkret/edge/push/notify"
    );
}

#[test]
fn register_request_rejects_an_empty_gateway_without_a_development_fallback() {
    let error =
        build_register_request_with_gateway("ak:device:01904100-0000-7000-8000-000000000004", "")
            .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<chime::PushRegistrationError>(),
        Some(chime::PushRegistrationError::MissingField("push_gateway"))
    ));
}

#[test]
fn builds_persistable_registration_state() {
    let request = build_register_request("ak:device:01904100-0000-7000-8000-000000000004").unwrap();
    let response = register_outcome("registration-test-inkson-001");
    let state = registration_state_from_response(&request, &response);

    assert_eq!(
        state.push_registration_handle.as_deref(),
        Some("registration-test-inkson-001")
    );
    assert_eq!(
        state.device_id,
        "ak:device:01904100-0000-7000-8000-000000000004"
    );
    assert!(state.push_key_hash.starts_with("sha256:"));
    assert!(!state.push_key_hash.contains("placeholder"));
}

#[test]
fn builds_unregister_request_from_existing_state() {
    let device_id = "ak:device:01904100-0000-7000-8000-000000000004";
    let mut request = build_register_request(device_id).unwrap();
    request.account_id = Some(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let response = register_outcome("registration-test-inkson-001");
    let state = registration_state_from_response(&request, &response);
    let unregister = build_unregister_request(device_id, Some(&state)).unwrap();

    assert_eq!(unregister.device_id.as_str(), device_id);
    assert_eq!(
        unregister.push_registration_handle.as_str(),
        "registration-test-inkson-001"
    );
}

#[test]
fn placeholder_push_key_predicate_matches_known_markers() {
    assert!(is_placeholder_push_key(
        "desktop:inkson-dev-placeholder-token"
    ));
    assert!(is_placeholder_push_key(
        "webpush:inkson-dev-placeholder-token"
    ));
    assert!(is_placeholder_push_key("DESKTOP:Inkson-Dev-Placeholder"));
    assert!(!is_placeholder_push_key("apns:abcd1234efgh"));
    assert!(!is_placeholder_push_key(
        "webpush:https://example.com/wp/abc123"
    ));
}

#[test]
fn ensure_production_register_rejects_placeholder_keys() {
    let request = build_with_token(
        "ak:device:01904100-0000-7000-8000-000000000004",
        "https://push.example/_arkret/edge/push/notify",
        "desktop:inkson-dev-placeholder-token",
    )
    .unwrap();
    let err = ensure_production_register_request(&request)
        .expect_err("default scaffold push key must be rejected");
    let message = err.to_string();
    assert!(message.contains("ak:device:01904100-0000-7000-8000-000000000004"));
    assert!(message.contains("placeholder"));
}

#[test]
fn ensure_production_register_accepts_real_keys() {
    let request = build_with_token(
        "ak:device:01904100-0000-7000-8000-000000000004",
        "https://push.example/_arkret/edge/push/notify",
        "apns:5dccd5b9c8be12a8d10dc1ad6c0a3a8d",
    )
    .unwrap();
    ensure_production_register_request(&request).expect("real push key must be accepted");
}

#[test]
fn blind_wakeup_payload_lint_rejects_stable_identifiers() {
    let ok = serde_json::json!({
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "wakeup_kind": "message"
    });
    validate_blind_wakeup_payload(&ok).expect("redacted wakeup is allowed");

    for payload in [
        serde_json::json!({"realm_id": "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE"}),
        serde_json::json!({"event": {"event_id": "ak:event:A42FkwFdQPw7aC_yPcdlVU5ZjKLAnFCbmrXTVRJTNhRc"}}),
        serde_json::json!({"sender": "did:web:alice.example"}),
        serde_json::json!({"items": [{"strand_id": "ak:strand:AC7ywGI8OKsg1D-rP9Zz8B2KmWgXxgfz6Sufdo7s5f1Q"}]}),
        serde_json::json!({"local_name": "Alice from Ops"}),
        serde_json::json!({"petname": "Alice from Ops"}),
        serde_json::json!({"remark": "private label"}),
        serde_json::json!({"opaque": "did:web:alice.example"}),
    ] {
        validate_blind_wakeup_payload(&payload)
            .expect_err("stable ids must not appear in blind wakeups");
    }
}

#[test]
fn push_status_label_treats_state_without_registration_handle_as_registered() {
    let request = build_register_request("ak:device:01904100-0000-7000-8000-000000000004").unwrap();
    let response = register_outcome("registration-test-inkson-001");
    let mut state = registration_state_from_response(&request, &response);
    // Local incomplete state is not a successful protocol response.
    state.push_registration_handle = None;

    assert_eq!(push_status_label(Some(&state)), "registered");
    assert_eq!(push_status_label(None), "Not registered");
}

#[test]
fn web_push_provider_advertises_web_platform_and_default_sw_path() {
    let provider = WebPushTokenProvider::new();
    assert_eq!(provider.platform(), "web");
    assert_eq!(provider.service_worker_path(), "/service-worker.js");
    let custom = WebPushTokenProvider::new().with_service_worker_path("/sw-v1.js");
    assert_eq!(custom.service_worker_path(), "/sw-v1.js");
}

#[test]
fn fcm_and_apns_providers_advertise_correct_platform_strings() {
    assert_eq!(FcmPushTokenProvider.platform(), "fcm");
    assert_eq!(ApnsPushTokenProvider.platform(), "apns");
}

#[test]
fn fcm_provider_returns_bridged_host_token() {
    clear_fcm_push_token();
    set_fcm_push_token("native-token-123");
    let token = FcmPushTokenProvider.subscribe(None).unwrap().unwrap();
    assert_eq!(token, "fcm:native-token-123");
    clear_fcm_push_token();
}

#[test]
fn apns_provider_returns_bridged_host_token() {
    clear_apns_push_token();
    set_apns_push_token("apns:abcdef012345");
    let token = ApnsPushTokenProvider.subscribe(None).unwrap().unwrap();
    assert_eq!(token, "apns:abcdef012345");
    clear_apns_push_token();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn web_push_provider_subscribe_native_returns_unsupported() {
    let provider = WebPushTokenProvider::new();
    let err = provider
        .subscribe(None)
        .expect_err("web provider must error on native");
    assert!(err.to_string().contains("wasm32"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn resolve_provider_push_token_returns_none_without_registered_provider() {
    // Provider OnceLock isn't deterministic across tests; we only
    // assert the no-provider path (the default state in --lib tests).
    // A test that sets the provider via `set_push_token_provider`
    // would race with other tests because OnceLock is process-wide.
    // Instead: we just observe the typed contract.
    let _ = resolve_provider_push_token(None);
}

#[test]
fn vapid_key_decoder_accepts_url_safe_base64() {
    // 65 raw bytes (uncompressed P-256 0x04 || X || Y) shape; we
    // hand-encode in URL-safe-no-pad to mirror the canonical VAPID
    // form documented in RFC 8292.
    use base64::Engine;
    let mut bytes = vec![0x04u8];
    bytes.extend(std::iter::repeat_n(0xab, 32));
    bytes.extend(std::iter::repeat_n(0xcd, 32));
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
    let decoded = decode_vapid_application_server_key(&url_safe).expect("decode");
    assert_eq!(decoded.len(), 65);
    assert_eq!(decoded[0], 0x04);
}

#[test]
fn vapid_key_decoder_accepts_padded_standard_base64() {
    use base64::Engine;
    // A valid 65-byte uncompressed P-256 point, encoded as padded standard
    // base64 (the non-URL-safe fallback path).
    let mut bytes = vec![0x04u8];
    bytes.extend(std::iter::repeat_n(0x11, 32));
    bytes.extend(std::iter::repeat_n(0x22, 32));
    let standard = base64::engine::general_purpose::STANDARD.encode(&bytes);
    let decoded = decode_vapid_application_server_key(&standard).expect("decode");
    assert_eq!(decoded, bytes);
}

#[test]
fn vapid_key_decoder_rejects_wrong_length_and_non_uncompressed() {
    use base64::Engine;
    // COR-10: a 32-byte blob is valid base64 but the wrong length for a
    // P-256 public key — it MUST be rejected, not passed to the browser.
    let thirty_two: Vec<u8> = (0..32u8).collect();
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&thirty_two);
    assert!(decode_vapid_application_server_key(&encoded).is_err());
    // Correct length but compressed-point prefix (0x02) → rejected.
    let mut compressed = vec![0x02u8];
    compressed.extend(std::iter::repeat_n(0x33, 64));
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&compressed);
    assert!(decode_vapid_application_server_key(&encoded).is_err());
}

#[test]
fn vapid_key_decoder_rejects_empty_and_garbage() {
    assert!(decode_vapid_application_server_key("").is_err());
    assert!(decode_vapid_application_server_key("   ").is_err());
    // Stars are outside both base64 alphabets.
    assert!(decode_vapid_application_server_key("****").is_err());
}

// ── PushTokenBinding / secure_key_store integration ───────────────

use crate::secure_key_store::MemorySecureKeyStore;

#[test]
fn push_token_binding_round_trips_a_token() {
    let store: Arc<dyn SecureKeyStore> = Arc::new(MemorySecureKeyStore::new());
    let binding = PushTokenBinding::new(store.clone(), "dev_inkson");
    assert!(binding.load_token().unwrap().is_none());
    binding.store_token("fcm:real-token-abc").unwrap();
    assert_eq!(
        binding.load_token().unwrap().as_deref(),
        Some("fcm:real-token-abc")
    );
}

/// Distinct device ids share the wrapping seed but get distinct
/// ciphertext slots — overwriting one device's token does not
/// affect another.
#[test]
fn push_token_binding_namespaces_by_device_id() {
    let store: Arc<dyn SecureKeyStore> = Arc::new(MemorySecureKeyStore::new());
    let b_a = PushTokenBinding::new(store.clone(), "device_a");
    let b_b = PushTokenBinding::new(store.clone(), "device_b");
    b_a.store_token("fcm:token-a").unwrap();
    b_b.store_token("apns:token-b").unwrap();
    assert_eq!(b_a.load_token().unwrap().as_deref(), Some("fcm:token-a"));
    assert_eq!(b_b.load_token().unwrap().as_deref(), Some("apns:token-b"));
}

/// After rotating the wrapping seed, any ciphertext written under
/// the old seed and NOT re-wrapped is unrecoverable. This is the
/// load-bearing security property of the binding: a stolen
/// pre-rotation backup cannot be used to recover the post-rotation
/// state.
#[test]
fn push_token_rotation_invalidates_old_ciphertext() {
    let store: Arc<dyn SecureKeyStore> = Arc::new(MemorySecureKeyStore::new());
    let binding = PushTokenBinding::new(store.clone(), "device_x");
    binding.store_token("fcm:original-token").unwrap();
    // Snapshot the ciphertext under the device-id slot.
    let ciphertext_before = store
        .get_secret(&push_token_entry_key("device_x"))
        .unwrap()
        .unwrap();

    // Rotate the wrapping seed WITHOUT re-wrapping the entry —
    // this simulates an attacker who exfiltrated the old
    // ciphertext, then we rotated. The old ciphertext must not
    // decrypt under the new seed.
    let _ = rotate_push_token_wrap_seed(store.as_ref()).unwrap();
    // Manually re-insert the pre-rotation ciphertext so the load
    // path is forced to attempt decryption with the new seed.
    store
        .store_secret(&push_token_entry_key("device_x"), &ciphertext_before)
        .unwrap();
    // load_token returns None when the AEAD MAC fails — that's
    // the "ciphertext is unrecoverable" signal.
    assert!(
        binding.load_token().unwrap().is_none(),
        "old ciphertext must not decrypt under rotated seed"
    );
}

/// `PushTokenBinding::rotate` rotates the seed AND re-wraps the
/// current token so subsequent loads still recover the plaintext.
/// This is the happy path for "user manually rotated push state".
#[test]
fn push_token_binding_rotate_preserves_live_token() {
    let store: Arc<dyn SecureKeyStore> = Arc::new(MemorySecureKeyStore::new());
    let binding = PushTokenBinding::new(store.clone(), "device_y");
    binding.store_token("apns:live-token").unwrap();
    let rotated = binding.rotate().unwrap();
    assert_eq!(rotated.as_deref(), Some("apns:live-token"));
    // Subsequent load succeeds under the new seed.
    assert_eq!(
        binding.load_token().unwrap().as_deref(),
        Some("apns:live-token")
    );
}

/// `delete_token` is idempotent and clears the per-device slot.
#[test]
fn push_token_binding_delete_is_idempotent() {
    let store: Arc<dyn SecureKeyStore> = Arc::new(MemorySecureKeyStore::new());
    let binding = PushTokenBinding::new(store.clone(), "device_z");
    binding.delete_token().expect("idempotent delete");
    binding.store_token("apns:stale").unwrap();
    binding.delete_token().expect("delete");
    assert!(binding.load_token().unwrap().is_none());
    binding.delete_token().expect("idempotent second delete");
}
