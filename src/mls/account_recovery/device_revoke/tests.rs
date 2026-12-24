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
        BackupKind::SecretStorage,
        "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
        &arkret_sdk::BackupActiveSeriesPointer::Absent {},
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

    assert!(operation.payload()["expected_commit_id"].is_null());
    let before = arkret_sdk::StreamCommitId::from_digest([9; 32]);
    let prior =
        BackupSeriesId::new("ak:backup_series:01964137-1000-7000-8000-0000000000b2").unwrap();
    let retained =
        BackupSeriesId::new("ak:backup_series:01964137-1000-7000-8000-0000000000a0").unwrap();
    let switch = build_active_series_event(
        &realm_id,
        principal_did.as_str(),
        &account_id,
        BackupKind::SecretStorage,
        "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
        &arkret_sdk::BackupActiveSeriesPointer::Active {
            current_commit_id: before.clone(),
            active_series_id: prior.clone(),
            series_pointer_revision: 1,
            series_tail_mutation_revision: 0,
            retained_superseded_series_ids: vec![retained.clone()],
            superseded_retention_revision: 1,
        },
        &source_stream_commit_id,
        &trust_anchor,
    )
    .unwrap();
    assert_eq!(switch.payload()["expected_commit_id"], before.as_str());
    assert_eq!(
        switch.payload()["source_commit_ref"]["stream_commit_id"],
        source_stream_commit_id.as_str()
    );
    assert_eq!(switch.payload()["series_pointer_revision"], "2");
    assert_eq!(
        switch.payload()["previous_series_ids"],
        serde_json::json!([retained, prior])
    );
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
        BackupKind::SecretStorage,
        "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
        &arkret_sdk::BackupActiveSeriesPointer::Absent {},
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
