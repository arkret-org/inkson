use serde_json::json;

use super::*;

fn target_proof() -> arkret_sdk::DevicePairingTargetProof {
    serde_json::from_value(json!({
        "account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture",
            "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
        },
        "device_id": "ak:device:01964137-0000-7000-8000-0000000000c1",
        "device_public_key_did": "did:key:z6MkogKw38hXxUkpMWitoBubBGHZzeGrQJ4oHF36iegUbmpA",
        "hpke_key": "z6LSriWhVBzW9Vz2PvqbieSz7Aa2hPLzTKJuDwXTMKFeomeW",
        "algorithms": ["HPKE-X25519-HKDF-SHA256-CHACHA20POLY1305", "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"],
        "client_nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        "gate_audience_uri": "https://account.example",
        "issued_at": "2026-10-14T08:00:00.000Z",
        "device_signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }))
    .unwrap()
}

#[test]
fn parses_device_list_response() {
    let payload = json!({
        "actor": "did:web:alice.example",
        "devices": [
            {
                "device_id": "device-1",
                "display_name": "Chrome · Windows",
                "status": "active",
                "verification_state": "verified",
                "verification_source": "pairing_code",
                "authorized_at": "2026-05-01T00:00:00.000Z"
            },
            {
                "device_id": "device-2",
                "status": "active",
                "verification_state": "unresolved",
                "authorized_at": "2026-05-05T12:34:56.000Z"
            }
        ]
    });
    let rows = parse_devices(&payload);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].device_id, "device-1");
    assert_eq!(rows[0].display_name, "Chrome · Windows");
    assert_eq!(rows[0].verification_source.as_deref(), Some("pairing_code"));
    assert_eq!(rows[0].authorized_at, "2026-05-01T00:00:00.000Z");
    // Missing display_name parses to an empty string (UI falls back
    // to the short device id).
    assert_eq!(rows[1].display_name, "");
    assert_eq!(rows[1].verification_state, "unresolved");
    assert_eq!(rows[1].verification_source, None);
}

#[test]
fn only_fenced_previous_authorizations_offer_reconfirmation() {
    let mut source = json!({"device_id":"device-1","verification_state":"stale","status":"generation_fenced","authorized_event_id":"ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"});
    assert!(
        parse_devices(&json!({"devices":[source]}))[0]
            .reconfirmation_ref
            .is_some()
    );
    for status in ["active", "revoked", "expired"] {
        source["status"] = json!(status);
        assert!(
            parse_devices(&json!({"devices":[source]}))[0]
                .reconfirmation_ref
                .is_none()
        );
    }
    source["status"] = json!("generation_fenced");
    source["authorized_event_id"] = json!(null);
    assert!(
        parse_devices(&json!({"devices":[source]}))[0]
            .reconfirmation_ref
            .is_none()
    );
}

#[test]
fn verification_source_labels_are_closed_and_do_not_invent_provenance() {
    assert_eq!(
        device_verification_source_label(Some("genesis")),
        Some(tr("settings.devices.source_genesis"))
    );
    assert_eq!(
        device_verification_source_label(Some("pairing_code")),
        Some(tr("settings.devices.source_pairing_code"))
    );
    assert_eq!(
        device_verification_source_label(Some("recovery")),
        Some(tr("settings.devices.source_recovery"))
    );
    assert_eq!(
        device_verification_source_label(Some("reconfirmation")),
        Some(tr("settings.devices.source_reconfirmation"))
    );
    assert_eq!(device_verification_source_label(Some("session")), None);
    assert_eq!(device_verification_source_label(None), None);
}

#[test]
fn parse_devices_does_not_invent_current_device_state() {
    let payload = json!({
        "principal_id": "ak:did_core:web:alice.example",
        "devices": [
            {
                "device_id": "device-1",
                "display_name": "Laptop",
                "status": "active",
                "verification_state": "verified"
            },
            {
                "device_id": "device-2",
                "display_name": "Phone",
                "status": "active",
                "verification_state": "verified"
            }
        ]
    });
    let rows = parse_devices(&payload);
    assert_eq!(rows.len(), 2);
}

#[test]
fn extract_device_pairing_token_handles_link_and_bare() {
    let attestation = target_proof();
    let proof = arkret_sdk::base64url_encode(
        arkret_sdk::canonical::canonical_json_bytes(&attestation).unwrap(),
    );
    let link = format!(
        "https://host.example/_arkret/open/device-pairings/resolve#token=abc123&proof={proof}"
    );
    assert_eq!(
        extract_device_pairing_token(&link),
        Some("abc123".to_owned())
    );
    assert_eq!(
        extract_device_pairing_target_proof(&link),
        Some(attestation)
    );
    assert_eq!(
        extract_device_pairing_token("  bare-token-xyz  "),
        Some("bare-token-xyz".to_owned())
    );
    assert_eq!(extract_device_pairing_token("   "), None);
}

#[test]
fn parse_devices_handles_missing_fields_gracefully() {
    let rows = parse_devices(&json!({}));
    assert!(rows.is_empty());
}
