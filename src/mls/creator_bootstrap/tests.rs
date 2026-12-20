use serde_json::json;

use super::*;

#[test]
fn creator_bootstrap_serializes_same_group_without_blocking_other_groups() {
    let first = creator_bootstrap_lock("test-account/device/realm-one".into());
    let second = creator_bootstrap_lock("test-account/device/realm-one".into());
    let other = creator_bootstrap_lock("test-account/device/realm-two".into());
    let guard = first.try_lock().unwrap();
    assert!(second.try_lock().is_err());
    assert!(other.try_lock().is_ok());
    drop(guard);
    assert!(second.try_lock().is_ok());
}

fn temp_store(name: &str) -> LocalStateStore {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    LocalStateStore::with_path(
        std::env::temp_dir().join(format!("inkson-creator-bootstrap-{name}-{stamp}.json")),
    )
}

/// Local roster/display cache for pending MLS hint tests.
/// It carries no authenticated authority current.
fn realm_projection(creator: &str) -> serde_json::Value {
    let principal_id = crate::mls_api_helpers::principal_core_id(creator).unwrap();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        principal_id,
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
    ));
    json!({
        "__kind": "realm",
        "member_roster_entries_limited": false,
        "member_roster_entries": [{ "actor_id": creator, "membership": "join" }],
        "summary": { "title": "Realm" }
    })
}

const ACTOR: &str = "did:web:alice.example";
const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

fn epoch_zero_snapshot(group_id: String) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
    garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
        scope_key: REALM.to_owned(),
        group_id,
        epoch: 0,
        admission_epoch: 0,
        group_state_event_id: None,
        salt_hex: "00".repeat(16),
        ciphertext_hex: "11".repeat(32),
        nonce_hex: "22".repeat(12),
        recorded_at: arkret_canonical::Timestamp::now(),
        epoch_started_at: arkret_canonical::Timestamp::now(),
        app_messages_observed: 0,
        aead_version: garth::mls::checkpoint::AEAD_VERSION_CHACHA20_POLY1305,
    }
}

#[test]
fn creator_of_an_encrypted_realm_without_local_mls_state_is_pending() {
    let mut store = temp_store("pending");
    store.save_realm_tree_projection(REALM, realm_projection(ACTOR));
    assert!(creator_mls_bootstrap_pending(&store, REALM, ACTOR));
}

#[test]
fn plaintext_realm_without_staged_genesis_is_not_a_resume_intent() {
    let mut store = temp_store("no-implicit-start");
    store.save_realm_tree_projection(REALM, realm_projection(ACTOR));
    assert!(!has_staged_creator_genesis(&store, REALM));

    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
    };
    store
        .save_mls_checkpoint(
            REALM,
            epoch_zero_snapshot(scope.canonical_mls_group_id().unwrap().to_string()),
        )
        .unwrap();
    assert!(has_staged_creator_genesis(&store, REALM));
}

#[test]
fn background_resume_requires_staged_or_exact_queued_genesis() {
    assert!(!creator_genesis_has_resume_evidence(false, false, false));
    assert!(creator_genesis_has_resume_evidence(false, true, false));
    assert!(creator_genesis_has_resume_evidence(false, false, true));
    assert!(!creator_genesis_has_resume_evidence(true, false, true));
    assert!(creator_genesis_has_resume_evidence(true, true, false));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn creator_probe_keeps_unknown_pending_and_recovers_on_the_same_current_handle() {
    let principal = format!(
        "did:web:pending-creator-{}.example",
        crate::operation::uuid_v7()
    );
    let account = crate::test_support::AccountFixture::new(&principal)
        .station(crate::test_support::SERVER_STATION_ID)
        .build();
    let authority = account.authority.clone();
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::Collaboration,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        account.authority.station_id.clone(),
        arkret_sdk::JoinRule::Invite,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api = crate::transport::TransportClient::unauthenticated(&format!(
        "http://{}",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let mut local = temp_store("pending-current-same-handle");
    local.switch_active_account(&account).unwrap();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(local));
    let reader = shared.clone();
    let writer = shared.clone();
    let handle = StateStoreHandle::new(
        move |read| read(&reader.lock().unwrap()),
        move |write| write(&mut writer.lock().unwrap()),
    );
    for phase in ["missing", "installed", "invalid_schema", "restored"] {
        if phase != "missing" {
            let mut value = serde_json::to_value(&genesis).unwrap();
            if phase == "invalid_schema" {
                value["schema"] = json!("ak.schema.unregistered_origin.v1");
                let invalid: arkret_sdk::RealmGenesis =
                    serde_json::from_value(value.clone()).unwrap();
                assert!(
                    invalid.validate().is_err(),
                    "this is parsed-but-invalid, not a JSON decode error"
                );
            }
            crate::test_support::install_current_entries(
                &mut shared.lock().unwrap(),
                REALM,
                vec![arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmGenesis,
                    revision: arkret_wire::CurrentRevision {
                        commit_id: arkret_wire::StreamCommitId::from_digest([0x61; 32]),
                        stream_position: 0,
                    },
                    value,
                }],
            );
        }
        let probe = should_resume_creator_genesis(&api, &handle, REALM, &authority);
        tokio::pin!(probe);
        // A unit-only fail-fast bound: this local classification must not
        // wait on an accepted/historical HTTP request. No UI budget changes.
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), probe.as_mut())
            .await
            .expect("creator probe unexpectedly awaited HTTP");
        let expected = if phase == "missing" || phase == "invalid_schema" {
            Err("MLS creator recovery awaits a complete current Realm origin".to_owned())
        } else {
            Ok(false)
        };
        assert_eq!(result, expected, "phase {phase}");
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            _ => panic!("phase {phase} unexpectedly connected for an accepted/historical read"),
        }
    }
}

#[tokio::test]
async fn complete_direct_current_without_original_work_does_not_open_another_creator_attempt() {
    let principal = format!(
        "did:web:direct-probe-{}.example",
        crate::operation::uuid_v7()
    );
    let account = crate::test_support::AccountFixture::new(&principal)
        .station(crate::test_support::SERVER_STATION_ID)
        .build();
    let mut store = temp_store("direct-creator-probe");
    store.switch_active_account(&account).unwrap();
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::DirectConversation,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        account.authority.station_id.clone(),
        arkret_sdk::JoinRule::Closed,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::InviteOnly,
        None,
        None,
    )
    .unwrap();
    let entries = vec![arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::RealmGenesis,
        revision: arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([0x62; 32]),
            stream_position: 0,
        },
        value: serde_json::to_value(genesis).unwrap(),
    }];
    store
        .install_current_product_view(
            crate::current_projection::RealmCurrentView::new(REALM, entries.clone(), false)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(creator_probe_current_purpose(&store, REALM), None);
    store
        .install_current_product_view(
            crate::current_projection::RealmCurrentView::new(REALM, entries, true).unwrap(),
        )
        .unwrap();
    assert_eq!(
        creator_probe_current_purpose(&store, REALM),
        Some(arkret_sdk::RealmPurpose::DirectConversation)
    );
    // The real purpose stays Direct. Without this holder's original work,
    // it must follow Welcome/recovery instead of inventing creator state.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api = crate::transport::TransportClient::unauthenticated(&format!(
        "http://{}",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let reader = shared.clone();
    let writer = shared.clone();
    let handle = StateStoreHandle::new(
        move |read| read(&reader.lock().unwrap()),
        move |write| write(&mut writer.lock().unwrap()),
    );
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        should_resume_creator_genesis(&api, &handle, REALM, &account.authority),
    )
    .await
    .expect("a device with no original creator work must not await HTTP");
    assert_eq!(result, Ok(false));
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        _ => panic!("a device without creator work must not read a founding authority"),
    }
    assert!(creator_genesis_has_resume_evidence(false, true, false));
    assert!(creator_genesis_has_resume_evidence(false, false, true));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ordinary_late_member_does_not_probe_prejoin_genesis_for_creator_recovery() {
    let principal = format!(
        "ak:did_core:web:late-member-{}.example",
        crate::operation::uuid_v7()
    );
    let authority = crate::test_support::authority_at_station(
        &principal,
        crate::test_support::SERVER_STATION_ID,
    );
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::Collaboration,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        arkret_sdk::DidCoreId::new(crate::test_support::SERVER_STATION_ID).unwrap(),
        arkret_sdk::JoinRule::Invite,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    // Hold no listening server: creator recovery must make no HTTP request
    // for a member with accepted ordinary current and no creator work.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let api = crate::transport::TransportClient::unauthenticated(&base).unwrap();
    for epoch in [None, Some(3)] {
        let mut store = temp_store("late-member-no-genesis-read");
        let account = crate::test_support::AccountFixture::new(&principal)
            .station(crate::test_support::SERVER_STATION_ID)
            .build();
        assert_eq!(account.authority, authority);
        store.switch_active_account(&account).unwrap();
        crate::test_support::install_current_entries(
            &mut store,
            REALM,
            vec![arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmGenesis,
                revision: arkret_wire::CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([0x61; 32]),
                    stream_position: 0,
                },
                value: serde_json::to_value(&genesis).unwrap(),
            }],
        );
        crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 3, 0);
        if let Some(epoch) = epoch {
            let mut checkpoint =
                epoch_zero_snapshot(scope.canonical_mls_group_id().unwrap().to_string());
            checkpoint.epoch = epoch;
            checkpoint.admission_epoch = epoch;
            store.save_mls_checkpoint(REALM, checkpoint).unwrap();
        }
        let store = std::sync::Arc::new(std::sync::Mutex::new(store));
        let reader = store.clone();
        let writer = store.clone();
        let handle = StateStoreHandle::new(
            move |read| read(&reader.lock().unwrap()),
            move |write| write(&mut writer.lock().unwrap()),
        );
        let probe = should_resume_creator_genesis(&api, &handle, REALM, &authority);
        tokio::pin!(probe);
        let result = std::future::poll_fn(|cx| std::future::Future::poll(probe.as_mut(), cx)).await;
        assert_eq!(
            result,
            Ok(false),
            "a late member must enter Welcome/commit recovery without reading prejoin history (local epoch {epoch:?})"
        );
    }
}

#[test]
fn optimistic_encrypted_realm_is_incomplete_before_authority_current_arrives() {
    let mut store = temp_store("optimistic-incomplete");
    store.save_realm_tree_projection(
        REALM,
        json!({
            "__kind": "realm",
            "summary": { "title": "Realm" }
        }),
    );
    // The gate is the local epoch-0 group material, so an optimistic
    // projection with no installed authority current is still incomplete
    // and the pending hint agrees with it exactly.
    assert!(creator_mls_bootstrap_incomplete(&store, REALM));
    assert!(creator_mls_bootstrap_pending(&store, REALM, ACTOR));
}

#[test]
fn checkpoint_event_ref_without_emitted_marker_remains_pending() {
    let mut store = temp_store("stale-checkpoint");
    store.save_realm_tree_projection(REALM, realm_projection(ACTOR));
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
    };
    let group_id = scope.canonical_mls_group_id().unwrap().to_string();
    let accepted_genesis =
        arkret_sdk::EventId::new("ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk").unwrap();
    let mut snapshot = epoch_zero_snapshot(group_id);
    snapshot.group_state_event_id = Some(accepted_genesis.clone());
    store.save_mls_checkpoint(REALM, snapshot).unwrap();

    // An isolated local field is not an accepted Genesis or an emitted
    // marker. Only the authenticated Station result can drive convergence.
    assert_eq!(
        store
            .mls_checkpoint_for(REALM)
            .unwrap()
            .group_state_event_id,
        Some(accepted_genesis)
    );
    assert!(!store.mls_genesis_emitted_for(REALM));
    assert!(creator_mls_bootstrap_pending(&store, REALM, ACTOR));
}

#[tokio::test]
async fn accepted_genesis_publication_failure_never_completes_bootstrap() {
    let directory = std::env::temp_dir().join(format!(
        "inkson-genesis-publication-failure-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path = directory.join("state.json");
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let mut store = LocalStateStore::with_path(path.clone());
    store
        .save_mls_checkpoint(
            REALM,
            epoch_zero_snapshot(scope.canonical_mls_group_id().unwrap().to_string()),
        )
        .unwrap();
    let before = store.durable_mls_checkpoint_for_scope(&scope).unwrap();
    store.conformance_fail_account_commit(true).unwrap();
    let accepted =
        arkret_sdk::EventId::new("ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk").unwrap();
    let result = store.mark_mls_genesis_emitted_for_scope_with_event(&scope, &accepted);
    store.conformance_fail_account_commit(false).unwrap();
    assert!(
        result.is_err(),
        "failed durable publication cannot acknowledge accepted Genesis locally"
    );
    assert!(
        creator_mls_bootstrap_incomplete(&store, REALM),
        "a failed publication remains pending even if its cache was updated"
    );
    assert_eq!(
        store.durable_mls_checkpoint_for_scope(&scope).unwrap(),
        before
    );
    store
        .mark_mls_genesis_emitted_for_scope_with_event(&scope, &accepted)
        .unwrap()
        .wait()
        .await
        .unwrap();
    let reopened = LocalStateStore::with_path(path);
    assert!(!creator_mls_bootstrap_incomplete(&reopened, REALM));
    assert_eq!(
        reopened
            .durable_mls_checkpoint_for_scope(&scope)
            .unwrap()
            .unwrap()
            .group_state_event_id
            .as_ref(),
        Some(&accepted)
    );
}

#[tokio::test]
async fn accepted_genesis_publication_preserves_an_installed_later_epoch() {
    let mut store = temp_store("genesis-preserves-later-epoch");
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let mut snapshot = epoch_zero_snapshot(scope.canonical_mls_group_id().unwrap().to_string());
    snapshot.epoch = 1;
    let current = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x51; 32]);
    store
        .install_accepted_mls_transition(&scope, snapshot, &current)
        .unwrap()
        .wait()
        .await
        .unwrap();
    let canonical = store
        .durable_mls_checkpoint_for_scope(&scope)
        .unwrap()
        .unwrap();
    let genesis = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x50; 32]);
    store
        .mark_mls_genesis_emitted_for_scope_with_event(&scope, &genesis)
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        store.durable_mls_checkpoint_for_scope(&scope).unwrap(),
        Some(canonical)
    );
    assert_eq!(
        store
            .mls_group_state_ref_for_scope(
                &scope,
                scope.canonical_mls_group_id().unwrap().as_ref(),
                1
            )
            .unwrap(),
        current
    );
}

#[test]
fn accepted_genesis_resumes_at_convergence_without_reauthoring() {
    let accepted =
        arkret_sdk::EventId::new("ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk").unwrap();
    assert_eq!(
        creator_genesis_resume_action(Some(&accepted), true).unwrap(),
        CreatorGenesisResumeAction::ConvergeAccepted
    );
    assert_eq!(
        creator_genesis_resume_action(Some(&accepted), false).unwrap(),
        CreatorGenesisResumeAction::ConvergeAccepted
    );
    assert_eq!(
        creator_genesis_resume_action(None, false).unwrap(),
        CreatorGenesisResumeAction::Author
    );
    assert!(creator_genesis_resume_action(None, true).is_err());
}

#[test]
fn station_absence_can_repair_only_unaccepted_epoch_zero_marker() {
    let mut store = temp_store("repair-stale-marker");
    store.save_realm_tree_projection(REALM, realm_projection(ACTOR));
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
    };
    let group_id = scope.canonical_mls_group_id().unwrap().to_string();
    store
        .save_mls_checkpoint(REALM, epoch_zero_snapshot(group_id.clone()))
        .unwrap();
    let stale =
        arkret_sdk::EventId::new("ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk").unwrap();
    store
        .mark_mls_genesis_emitted_for_effective_scope_with_event(REALM, &stale)
        .unwrap();

    store.clear_unaccepted_creator_mls_genesis(REALM).unwrap();

    assert!(!store.mls_genesis_emitted_for(REALM));
    let snapshot = store.mls_checkpoint_for(REALM).unwrap();
    assert_eq!(snapshot.epoch, 0);
    assert!(snapshot.group_state_event_id.is_none());
    assert!(
        store
            .mls_group_state_ref_for_scope(&scope, &group_id, 0)
            .is_err()
    );
}

#[test]
fn the_local_gate_is_group_material_only_and_never_classifies_the_actor() {
    // Creator identity is resolved against the accepted founding authority
    // by `authenticated_account_is_realm_creator`, never from a local
    // projection. The synchronous gate is therefore identical for every
    // actor: it answers only "does this device still owe epoch-0 work".
    let mut store = temp_store("actor-independent");
    store.save_realm_tree_projection(REALM, realm_projection(ACTOR));
    assert_eq!(
        creator_mls_bootstrap_pending(&store, REALM, ACTOR),
        creator_mls_bootstrap_pending(&store, REALM, "did:web:bob.example"),
    );
    assert!(creator_mls_bootstrap_pending(&store, REALM, ACTOR));
}

#[test]
fn a_device_without_epoch_zero_material_still_owes_creator_bootstrap() {
    // A device that never staged epoch-0 material has nothing to converge
    // locally; the asynchronous entry point resolves whether it is the
    // creator at all, and a non-creator joins through a Welcome instead.
    let store = temp_store("unknown");
    assert!(creator_mls_bootstrap_incomplete(&store, REALM));
}

#[test]
fn an_installed_later_epoch_is_owned_by_commit_convergence_not_bootstrap() {
    let mut store = temp_store("advanced-epoch");
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
    };
    let group_id = scope.canonical_mls_group_id().unwrap().to_string();
    let mut advanced = epoch_zero_snapshot(group_id);
    advanced.epoch = 3;
    store.save_mls_checkpoint(REALM, advanced).unwrap();
    assert!(!creator_mls_bootstrap_incomplete(&store, REALM));
}
