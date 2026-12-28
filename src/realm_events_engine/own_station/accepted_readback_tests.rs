use serde_json::json;

use super::*;

#[tokio::test]
async fn unavailable_realm_detail_does_not_read_an_inaccessible_snapshot() {
    let account = crate::test_support::authority_at_station(
        "did:web:alice.example",
        "ak:did_core:web:test-server.example",
    );
    let (client, server) =
        crate::transport::own_station_results::test_http::client(&account, vec![]);
    // Close the listener so any independent HTTP read fails immediately.
    server.join().unwrap();
    let (realm, ..) = readback_ids();
    let mut frame: arkret_sdk::sync::AccountSubscribeFrame = serde_json::from_value(json!({
        "kind": "delta", "cursor": "ak:cursor:Yg",
        "realms_page": { (realm.as_str()): { "unavailable": { "error_code": "not_found" } } }
    }))
    .unwrap();
    let proof = account_frame(client.clone(), &frame, &mut Default::default())
        .await
        .unwrap();
    assert!(proof.current_snapshots().is_empty());
    assert!(
        proof.product_frame(&frame).realms_page.unwrap().entries[realm.as_str()]
            .unavailable
            .is_some()
    );

    frame
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(realm.as_str())
        .unwrap()
        .streams = Some(vec![]);
    let failure = account_frame(client, &frame, &mut Default::default())
        .await
        .err();
    assert!(matches!(failure, Some(garth::Error::Protocol(reason))
        if reason.contains("unavailable Realm detail cannot carry projection data")));
}

#[tokio::test]
async fn unavailable_sidecar_head_is_isolated_without_publishing_current() {
    let account = crate::test_support::authority_at_station(
        "did:web:agent.example",
        "ak:did_core:web:test-server.example",
    );
    let (client, server) =
        crate::transport::own_station_results::test_http::client(&account, vec![]);
    server.join().unwrap();
    let (_, sidecar_id, _) = readback_ids();
    let target = StreamRef::Realm {
        realm_id: sidecar_id,
    };
    let frame = serde_json::from_value(json!({
        "kind": "delta", "cursor": "ak:cursor:Yg",
        "sidecar_windows":[{"window":{
            "stream_ref": target, "head_commit_id": arkret_wire::StreamCommitId::from_digest([42;32]),
            "next_position": 8, "limited": true, "max_window_event_count": 2,
            "complete": true
        },"committed_events":[]}]
    })).unwrap();
    let proof = account_frame(client, &frame, &mut Default::default())
        .await
        .unwrap();
    assert!(proof.isolated_streams().contains(&target));
    assert!(proof.own_pages().is_empty());
    assert!(proof.current_snapshots().is_empty());
    assert!(proof.own_replicas.is_empty());
}

#[test]
fn bound_readback_session_guard_is_safe_inside_the_store_write_callback() {
    let account = crate::test_support::authority_at_station(
        "did:web:alice.example",
        "ak:did_core:web:test-server.example",
    );
    let (client, server) =
        crate::transport::own_station_results::test_http::client(&account, vec![]);
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let directory = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(std::sync::Mutex::new(
        crate::state::LocalStateStore::with_path(directory.path().join("state.json")),
    ));
    let write_store = store.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        |_| panic!("the in-transaction session guard must not re-read the store signal"),
        move |write| write(&mut write_store.lock().unwrap()),
    );
    let session_active = || require_readback_session(&client, &account, epoch).is_ok();
    handle.write(|_| assert!(session_active()));
    server.join().unwrap();
}

fn readback_ids() -> (
    arkret_sdk::RealmId,
    arkret_sdk::RealmId,
    arkret_sdk::EventId,
) {
    (
        arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
        arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [118; 32],
        )),
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [119; 32]),
    )
}

#[test]
fn accepted_identity_and_author_plaintext_cannot_replace_verified_native_history() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = crate::state::LocalStateStore::with_path(directory.path().join("state.json"));
    store.switch_test_account("did:web:alice.example");
    let account = store.active_authority().unwrap();
    let (realm, sidecar, event) = readback_ids();
    let strand = "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
    let message = arkret_sdk::MessageId::from_event_id(&event);
    store.append_raw_operation(
        "accepted-local-operation",
        Some(realm.to_string()),
        json!({"event_id":event, "kind":arkret_sdk::EventKind::MessageCreate.as_str(),
            "strand_id":strand, "message_id":message, "encrypted_content":true,
            "status":"committed"}),
    );
    store.save_private_plaintext(
        realm.as_str(),
        strand,
        &format!("message:{message}"),
        "private author text",
    );
    assert_eq!(store.load().raw_operations.len(), 1);
    assert!(store.verified_sidecar_inputs(realm.as_str()).is_err());
    assert!(require_accepted_sidecar_event(&store, &account, &sidecar, &event).is_err());
    assert_eq!(store.load().raw_operations.len(), 1);
    assert_eq!(store.active_authority().as_ref(), Some(&account));
}

#[test]
fn readback_resolves_the_source_project_from_the_verified_private_stream() {
    let directory = tempfile::tempdir().unwrap();
    let mut store =
        crate::state::LocalStateStore::with_path(directory.path().join("readback.json"));
    store.switch_test_account("did:web:alice.example");
    let id = arkret_sdk::RealmId::new(crate::state::install_private_cut(&mut store)).unwrap();
    let (_, history) = store.verified_sidecar_inputs(id.as_str()).unwrap();
    let create = &history[id.as_str()][0].event;
    let owner = create.actor_id.as_account_id().unwrap();
    let source: arkret_sdk::RealmId =
        serde_json::from_value(create.payload["object"]["source_realm_id"].clone()).unwrap();
    assert_ne!(source, id);
    assert_eq!(
        verified_sidecar_project(&store, owner, &id).unwrap(),
        source
    );
    assert!(verified_sidecar_project(&store, owner, &source).is_err());
    assert!(require_accepted_sidecar_event(&store, owner, &id, &create.event_id).is_err());
}
