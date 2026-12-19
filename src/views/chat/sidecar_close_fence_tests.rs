use super::*;

fn fixture() -> (
    tempfile::TempDir,
    LocalStateStore,
    arkret_sdk::AccountId,
    arkret_sdk::DeviceId,
    String,
) {
    use crate::test_support::committed_event::{fixture_time, verified_realm_fixture_as};

    let directory = tempfile::tempdir().unwrap();
    let mut store = LocalStateStore::with_path(directory.path().join("state.json"));
    store
        .switch_active_account(
            &crate::test_support::AccountFixture::new(
                crate::test_support::committed_event::endpoint_anchor()
                    .resolution
                    .did
                    .as_str(),
            )
            .station("ak:did_core:web:station.example")
            .build(),
        )
        .unwrap();
    let authority = store.active_authority().unwrap();
    let device = crate::test_support::committed_event::endpoint_anchor()
        .device_id
        .clone();
    let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [71; 32],
    ));
    let (bundle, ..) = verified_realm_fixture_as(
        realm.clone(),
        Vec::new(),
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
        device.as_str(),
    );
    let (snapshot, rows) = crate::realm_events_engine::private_cut(1);
    let (_, definition) = snapshot.sidecar_history_definition().unwrap();
    let sidecar: arkret_sdk::Sidecar = serde_json::from_value(definition.clone()).unwrap();
    let realm = sidecar.source_realm_id;
    let mut state = store.load();
    state.device_authoring_authority = Some(crate::state::PersistedDeviceAuthoringAuthority {
        account_id: authority.clone(),
        device_id: device.clone(),
        device_projection: arkret_models_crypto::VerifiedDeviceProjection {
            device_signing_key_did: arkret_sdk::DidKey::new(
                "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
            )
            .unwrap(),
            hpke_key: arkret_sdk::NonEmptyString::new("hpke-test").unwrap(),
            device_authorize_event_id: bundle.genesis_event.event_id,
            authorized_device_generation: 0,
            device_status: arkret_models_crypto::DeviceStatus::Active,
            authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
                not_before: fixture_time(0),
                expires_at: None,
            },
            attested_at: fixture_time(0),
            expires_at: fixture_time(100),
        },
        authoring_generation: crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: authority.principal_id.clone(),
            generation_ref: "generation-0".to_owned(),
        },
    });
    state.verified_sidecar_history.insert(
        serde_json::to_string(&snapshot.visible_stream_heads[0].stream_ref).unwrap(),
        rows.into(),
    );
    state
        .verified_sidecar_current
        .insert(sidecar.id.to_string(), snapshot.into());
    store.save(state);
    (directory, store, authority, device, realm.to_string())
}

#[tokio::test]
async fn close_cut_refuses_changed_signed_current_after_a_suspension() {
    let (_dir, mut store, authority, device, realm) = fixture();
    let captured = SidecarCloseCutFence::capture(&store, &authority, &device, &realm).unwrap();
    captured.check(&store, &authority, &device, &realm).unwrap();
    tokio::task::yield_now().await;
    let mut state = store.load();
    let id = store
        .private_stream_for_project(&authority, &realm)
        .unwrap()
        .unwrap();
    let snapshot = state.verified_sidecar_current.get_mut(&id).unwrap();
    snapshot.created_at += jiff::SignedDuration::from_secs(1);
    crate::test_support::committed_event::FixtureStation::did_web().sign_snapshot(snapshot);
    store.save(state);
    assert!(captured.check(&store, &authority, &device, &realm).is_err());
    let replacement = SidecarCloseCutFence::capture(&store, &authority, &device, &realm).unwrap();
    replacement
        .check(&store, &authority, &device, &realm)
        .unwrap();
}

#[tokio::test]
async fn close_cut_refuses_switched_account_and_replaced_device_after_a_suspension() {
    let (_dir, mut store, authority, device, realm) = fixture();
    let captured = SidecarCloseCutFence::capture(&store, &authority, &device, &realm).unwrap();
    tokio::task::yield_now().await;
    let mut state = store.load();
    state.device_authoring_authority.as_mut().unwrap().device_id =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000002").unwrap();
    store.save(state);
    assert!(captured.check(&store, &authority, &device, &realm).is_err());
    store.switch_test_account("did:web:bob.example");
    assert!(captured.check(&store, &authority, &device, &realm).is_err());
}

#[test]
fn close_cut_requires_complete_history_and_current_authoring_generation() {
    let (_dir, mut store, authority, device, realm) = fixture();
    let captured = SidecarCloseCutFence::capture(&store, &authority, &device, &realm).unwrap();
    let mut state = store.load();
    state
        .device_authoring_authority
        .as_mut()
        .unwrap()
        .authoring_generation
        .generation_ref = "generation-1".to_owned();
    store.save(state);
    assert!(captured.check(&store, &authority, &device, &realm).is_err());
    let mut state = store.load();
    state
        .verified_sidecar_current
        .get_mut(
            &store
                .private_stream_for_project(&authority, &realm)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .visible_stream_heads
        .push(arkret_sdk::CommitStreamHead {
            stream_ref: arkret_sdk::StreamRef::Realm {
                realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [74; 32],
                )),
            },
            commit_id: arkret_sdk::StreamCommitId::from_digest([75; 32]),
            stream_position: 0,
        });
    store.save(state);
    assert!(SidecarCloseCutFence::capture(&store, &authority, &device, &realm).is_none());
}

#[test]
fn close_authoring_refuses_a_replaced_signer_even_on_the_same_cut() {
    let (_dir, store, authority, device, realm) = fixture();
    let _scope_guard =
        crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&authority, &device)));
    let signer = std::sync::Arc::new(crate::event_signer::build_ed25519_signer(
        [81; 32],
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
    ));
    let _signer_guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer));
    let session = crate::transport::auth::AuthoringSessionFence::capture().unwrap();
    let captured = SidecarCloseCutFence::capture(&store, &authority, &device, &realm).unwrap();
    let replacement = std::sync::Arc::new(crate::event_signer::build_ed25519_signer(
        [82; 32],
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
    ));
    // Installation is intentionally first-write-only. An actual rotation
    // uses replacement, which must invalidate the captured signer instance.
    let previous = crate::event_signer::replace_active_signer(Some(replacement.clone())).unwrap();
    assert!(std::sync::Arc::ptr_eq(&previous, &session.signer));
    assert!(std::sync::Arc::ptr_eq(
        &crate::event_signer::active_signer().unwrap(),
        &replacement,
    ));
    assert!(
        check_sidecar_close_authoring(&captured, &session, &store, &authority, &device, &realm)
            .is_err()
    );
}
