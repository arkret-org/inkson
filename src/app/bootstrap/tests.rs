use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failed_keypackage_publication_preserves_private_keys_without_usable_inventory() {
    use base64::Engine as _;

    use crate::secure_key_store::SecureKeyStore as _;

    let account = crate::test_support::authority("did:web:keypackage-failure.example");
    let device =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002".to_owned())
            .unwrap();
    let store = crate::secure_key_store::MemorySecureKeyStore::new();
    let mut retained: std::collections::BTreeMap<String, String> = Default::default();
    for _ in 0..2 {
        let result = publish_fresh_local_mls_key_package_batch(
            "invalid-station-url",
            "unavailable-session",
            &account,
            &device,
            &store,
            2,
        )
        .await;
        assert!(result.is_err());
        let keys = store.list_secret_keys(None).unwrap();
        assert!(keys.len() >= retained.len() + 2);
        for (key, original) in &retained {
            assert_eq!(store.get_secret(key).unwrap().as_ref(), Some(original));
        }
        for key in &keys {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(store.get_secret(key).unwrap().unwrap())
                .unwrap();
            arkret_sdk::ArkretMlsIdentity::restore_test_codec_identity(
                arkret_sdk::ActorId::account(account.clone()),
                arkret_sdk::MlsEndpointIdentity::HumanDevice {
                    principal_id: account.principal_id.clone(),
                    device_id: device.clone(),
                },
                &bytes,
            )
            .unwrap();
        }
        retained = keys
            .into_iter()
            .map(|key| {
                let original = store.get_secret(&key).unwrap().unwrap();
                (key, original)
            })
            .collect();
        assert!(
            crate::mls::runtime::load_mls_key_package_inventory(&store, &account, &device,)
                .unwrap()
                .entries
                .is_empty()
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn busy_keypackage_maintenance_cannot_report_publication_success() {
    let authority = crate::test_support::authority_at_station(
        "ak:did_core:web:lease-test.example",
        "ak:did_core:web:lease-test.example",
    );
    let device =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001".to_owned())
            .unwrap();
    let endpoint = format!(
        "https://{}.example",
        crate::random::base64url_token(24, "test lease endpoint").unwrap()
    );
    let holder = crate::keypackage_maintenance::acquire(&endpoint, &authority, &device)
        .await
        .unwrap()
        .unwrap();
    let result = maintain_local_mls_key_packages(&endpoint, "unused", &authority, &device).await;
    holder.release().await.unwrap();
    assert!(result.is_err_and(|error| error.contains("held by another runtime; retry")));
    let replacement = crate::keypackage_maintenance::acquire(&endpoint, &authority, &device)
        .await
        .unwrap()
        .unwrap();
    replacement.release().await.unwrap();
}

#[test]
fn local_mls_refresh_epoch_comes_only_from_persisted_checkpoints() {
    assert_eq!(max_local_checkpoint_epoch([]), 0);
    assert_eq!(max_local_checkpoint_epoch([2, 7, 3]), 7);
}

/// One account-viewer device row.
fn device_row(device_id: &str, extra: serde_json::Value) -> Value {
    let mut row = serde_json::json!({ "device_id": device_id });
    for (key, value) in extra.as_object().unwrap() {
        row[key] = value.clone();
    }
    row
}

#[test]
fn a_revoked_device_is_never_reported_as_authorized() {
    let revoked = device_row(
        "ak:device:0196419b-0000-7000-8000-000000000001",
        serde_json::json!({ "status": "revoked", "verification_state": "stale" }),
    );
    assert!(!device_authorization_from_record(&revoked));
}

#[test]
fn a_device_row_without_the_verification_checkpoint_is_not_authorized() {
    let unknown = device_row(
        "ak:device:0196419b-0000-7000-8000-000000000002",
        serde_json::json!({}),
    );
    assert!(!device_authorization_from_record(&unknown));

    let authorized = device_row(
        "ak:device:0196419b-0000-7000-8000-000000000002",
        serde_json::json!({
            "status": "active",
            "verification_state": "verified",
            "verification_source": "genesis",
            "authorized_event_id": "ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk"
        }),
    );
    assert!(device_authorization_from_record(&authorized));
}

#[test]
fn the_account_viewer_reports_other_active_devices_only_when_they_are_live() {
    let viewer = serde_json::json!({
        "devices": [
            { "device_id": "ak:device:0196419b-0000-7000-8000-000000000001", "status": "active" },
            {
                "device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
                "status": "revoked"
            },
        ]
    });
    assert!(!account_has_other_active_devices_from_account_viewer(
        &viewer,
        "ak:device:0196419b-0000-7000-8000-000000000001"
    ));
    assert!(account_has_other_active_devices_from_account_viewer(
        &viewer,
        "ak:device:0196419b-0000-7000-8000-000000000002"
    ));
}

#[test]
fn a_batch_is_acknowledged_only_after_every_message_is_durably_journalled() {
    // The ACK deletes the server-side copy, so a partially journalled or
    // unpersisted batch must be redelivered instead of acknowledged.
    assert!(should_ack_device_message_batch(true, None));
    assert!(!should_ack_device_message_batch(false, None));
    assert!(!should_ack_device_message_batch(
        true,
        Some("state write failed")
    ));
}

#[test]
fn a_recovery_public_key_backup_is_detected_in_any_series() {
    let list = serde_json::json!({
        "backups": [crate::test_support::key_backup_envelope_fixture(
            0,
            "ak:backup_series:0196419b-0000-7000-8000-00000000000a",
            "mls_account_secret",
            "recovery_public_key",
        )]
    });
    assert!(recovery_public_key_secret_storage_backup_present(&list));
    assert!(!recovery_public_key_secret_storage_backup_present(
        &serde_json::json!({ "backups": [] })
    ));
}
