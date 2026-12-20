use super::*;

#[test]
fn active_series_actor_core_uses_the_bound_full_signer_did() {
    let principal_did =
        Did::new("did:webvh:z6mkfixture:principal.example:webvh:1".to_owned()).unwrap();
    let principal = arkret_sdk::project_did_to_core_id(&principal_did).unwrap();

    let resolved = signer_did_for_principal(principal_did.as_str(), &principal).unwrap();

    assert_eq!(resolved, principal_did);
}

#[test]
fn active_series_actor_rejects_a_signer_for_another_principal() {
    let principal = arkret_sdk::project_did_to_core_id(
        &Did::new("did:webvh:z6mkfixture:principal.example:webvh:1".to_owned()).unwrap(),
    )
    .unwrap();

    let error =
        signer_did_for_principal("did:webvh:z6mkother:principal.example:webvh:2", &principal)
            .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("does not project to the key-backup actor")
    );
}

/// Same shape as
/// `recovery_flow::genesis_policy_uses_explicit_account_station_before_app_connect`:
/// first enrollment authors the active-series pointer before `describe`
/// installs the ambient authoring Station, so the builder must take the
/// Station from the closed `AccountId` it is given and author under that
/// account. The 2026-09-04 joint run stalled onboarding at exactly this
/// step ("no authoring Station is selected") when only the policy half
/// had been made explicit.
#[test]
fn active_series_event_uses_the_explicit_account_station_before_app_connect() {
    crate::operation::set_authoring_station_id(None);
    let principal_did = Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
    let account_id = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&principal_did).unwrap(),
        arkret_sdk::DidCoreId::new(
            "ak:did_core:webvh:z6mkfixture:onboarding-station.example".to_owned(),
        )
        .unwrap(),
    );
    let verification_method = format!("{principal_did}#founding-device");
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [9_u8; 32],
        principal_did.as_str(),
        verification_method.clone(),
    );
    let _signer_guard =
        crate::event_signer::ActiveSignerTestGuard::replace(Some(std::sync::Arc::new(signer)));
    let realm_id = arkret_sdk::RealmId::new(
        "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h".to_owned(),
    )
    .unwrap();
    let source_stream_commit_id = arkret_sdk::StreamCommitId::from_digest([7; 32]);
    let trust_anchor = ControllerBackupTrustAnchor {
        authorize_event_id: arkret_sdk::EventId::new(
            "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD".to_owned(),
        )
        .unwrap(),
        generation_ref: 1,
    };

    let operation = build_active_series_event(
        &realm_id,
        principal_did.as_str(),
        &account_id,
        BackupRotationKind::SecretStorage,
        "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
        1,
        &[],
        &source_stream_commit_id,
        &trust_anchor,
    )
    .unwrap();

    assert_eq!(
        operation.actor_id(),
        &arkret_sdk::ActorId::account(account_id.clone())
    );
    assert_eq!(
        operation.actor_id().fixed_route_service_id(),
        Some(&account_id.station_id)
    );
    assert_eq!(
        operation.payload()["source_commit_ref"]["stream_commit_id"],
        source_stream_commit_id.as_str()
    );
    assert_eq!(
        operation.payload()["source_commit_ref"]["device_generation"],
        1
    );
    assert!(operation.payload().get("source_ref").is_none());

    let other_account = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(
            &Did::new("did:webvh:z6mkother:principal.example".to_owned()).unwrap(),
        )
        .unwrap(),
        account_id.station_id.clone(),
    );
    let error = build_active_series_event(
        &realm_id,
        principal_did.as_str(),
        &other_account,
        BackupRotationKind::SecretStorage,
        "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
        1,
        &[],
        &source_stream_commit_id,
        &trust_anchor,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match the supplied account")
    );
}

#[tokio::test]
async fn pending_rotation_index_round_trips_and_clears() {
    // pending_rotation_key resolves through the process-global
    // device-seed scope installed by activate().
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let store = garth::MemorySecureKeyStore::new();
    let user_store = crate::secure_key_store::UserLocalStore::new(
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
        ),
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000011".to_owned())
            .unwrap(),
    )
    .unwrap();
    user_store.activate();
    let target = "ak:device:01964137-0000-7000-8000-000000000022";
    let pending = PendingRotation {
        transaction_id: TransactionId::new("ak:transaction:01964137-0000-7000-8000-000000000033")
            .unwrap(),
        actor_id: "ak:did_core:webvh:z6mkfixture".to_owned(),
        current_device_id: "ak:device:01964137-0000-7000-8000-000000000011".to_owned(),
    };

    save_pending_rotation(&store, target, &pending)
        .await
        .unwrap();
    let restored = load_pending_rotation(&store, target).unwrap().unwrap();
    assert_eq!(restored.transaction_id, pending.transaction_id);
    assert_eq!(restored.actor_id, pending.actor_id);
    assert_eq!(restored.current_device_id, pending.current_device_id);

    clear_pending_rotation(&store, target).unwrap();
    clear_pending_rotation(&store, target).unwrap();
    assert!(load_pending_rotation(&store, target).unwrap().is_none());
}
