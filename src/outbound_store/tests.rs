use garth::SecureKeyStore as _;

use super::*;
use crate::operation::AuthoredEventExt as _;
use crate::test_support as fixture;

// Successful creator writes and ingress retirement publish one process-wide watch.
// Hold this lock for the whole test, before any device-scope test guard.
fn creator_watch_test_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &GATE
}

fn creator_fixture(device: &str) -> (MlsCreatorBootstrapIntent, garth::QueuedSubmission) {
    let mut events = crate::event_submit::author_event_unit_for_test(
        crate::event_builders::build_realm_bootstrap_steps_for_station(
            fixture::core_id(fixture::STATION_ID),
            arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            "did:web:alice.example",
            "did:web:principal.example",
            "https://principal.example",
            "Creator intent",
            None,
            "invite_only",
            "invite",
            "since_join",
            "standard",
            "closed",
            "sha256",
            "ak:trust_domain:did.web.example",
            &[],
            None,
        )
        .unwrap(),
    )
    .unwrap();
    for event in &mut events {
        event
            .sign_ed25519(
                "did:web:alice.example",
                format!("did:web:alice.example#{device}"),
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            )
            .unwrap();
    }
    let submission = garth::QueuedSubmission::realm_bootstrap(
        arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission {
            unit_kind: arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
            idempotency_key: serde_json::from_value(serde_json::json!("01904100-0000-7000-8000-000000000001")).unwrap(),
            events: events.into_iter().map(|event| arkret_wire::EventAdmissionSubmission::new(event.into_event())).collect(),
        },
    ).unwrap();
    let intent =
        crate::event_submit::creator_intent_for_submission(&submission, fixture::device_id(device))
            .unwrap();
    (intent, submission)
}

const CREATOR_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000000001";

#[test]
fn mls_vault_mutation_uses_a_separate_gate_from_standard_writes() {
    assert!(!std::ptr::eq(
        outbound_write_gate(OutboundLane::MlsCommit),
        outbound_write_gate(OutboundLane::Standard),
    ));
}

#[tokio::test]
async fn validated_vault_rechecks_changed_bytes_and_account_at_the_same_position() {
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    let owner = intent.owner_actor_id().as_account_id().unwrap().clone();
    let mut state = DurableOutboundState::default();
    state.freeze_creator_intent(intent, submission).unwrap();
    let store = crate::secure_key_store::MemorySecureKeyStore::new();
    let key = "validated-vault-test";
    let metadata = pages::metadata(&mut state).unwrap();
    let replacement = pages::encode(
        &store,
        key,
        None,
        &DurableOutboundState::default(),
        &state,
        metadata,
        false,
    )
    .await
    .unwrap();
    assert!(
        store
            .compare_exchange_records_durable(key, None, &replacement.root, &replacement.records)
            .await
            .unwrap()
    );
    let (_, first, _) = read_validated_queue(&store, key, Some(&owner))
        .await
        .unwrap();
    let (_, second, _) = read_validated_queue(&store, key, Some(&owner))
        .await
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &second));
    let foreign = arkret_sdk::AccountId::new(
        fixture::core_id("ak:did_core:web:other.example"),
        fixture::core_id("ak:did_core:web:foreign.example"),
    );
    assert!(
        read_validated_queue(&store, key, Some(&foreign))
            .await
            .is_err()
    );
    let mut damaged: serde_json::Value = serde_json::from_slice(&replacement.root).unwrap();
    damaged["pages"] = serde_json::json!([]);
    store
        .store_secret_bytes(key, damaged.to_string().as_bytes())
        .unwrap();
    let (_, _, quarantined) = read_validated_queue(&store, key, Some(&owner))
        .await
        .unwrap();
    assert!(quarantined);
}

#[tokio::test]
async fn ordinary_queue_commits_do_not_invalidate_creator_readiness() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::readiness.standard";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let mut creator_changes = subscribe_creator_committed_changes();
    let mut queue_changes = subscribe_committed_changes();
    for native_file in [false, true] {
        creator_changes.borrow_and_update();
        queue_changes.borrow_and_update();
        if native_file {
            mutate_queue_in_file(&path, |queue| {
                queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
                Ok(())
            })
            .await
            .unwrap();
        } else {
            mutate_queue_in_store(&store, key, |queue| {
                queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
                Ok(())
            })
            .await
            .unwrap();
        }
        assert!(queue_changes.has_changed().unwrap());
        assert!(!creator_changes.has_changed().unwrap());
        let (intent, submission) = creator_fixture(CREATOR_DEVICE);
        if native_file {
            mutate_state_in_file(&path, None, |state| {
                state.freeze_creator_intent(intent, submission)
            })
            .await
            .unwrap();
        } else {
            mutate_state_in_store(&store, key, |state| {
                state.freeze_creator_intent(intent, submission)
            })
            .await
            .unwrap();
        }
        assert!(creator_changes.has_changed().unwrap());
    }
    creator_changes.borrow_and_update();
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    assert!(
        mutate_state_in_store(&RefusingStore, key, |state| state
            .freeze_creator_intent(intent, submission))
        .await
        .is_err()
    );
    assert!(!creator_changes.has_changed().unwrap());
}

fn creator_acceptance(
    intent: &MlsCreatorBootstrapIntent,
) -> (
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
    arkret_wire::RealmStateSnapshot,
) {
    use arkret_wire::*;
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) = intent.signed_scope_create_unit() else { panic!("fixture is a Realm bootstrap") };
    let event = unit.events[0].event.clone();
    let time = event.created_at;
    // Shape-only acceptance for storage fault tests. Cryptographic source
    // authentication is covered by the host's Garth gate and live tests.
    let signature = |_context| DetachedObjectSignature {
        verification_method: DidUrl::new("did:web:principal.example#key").unwrap(),
        created_at: time,
        signature: Base64UrlString::new("AA").unwrap(),
    };
    let commit = StreamCommit {
        commit_id: StreamCommitId::from_digest([7; 32]),

        stream_ref: StreamRef::Realm {
            realm_id: event.require_realm_id().unwrap().clone(),
        },
        stream_position: 0,
        previous_commit_ref: None,
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone()),
        committed_at: time,
        producer_signer_fact_digest: None,
        signature: signature(DetachedSignatureContext::StreamCommit),
    };
    let head = CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: 0,
        commit_id: commit.commit_id.clone(),
    };
    let root = RealmAuthorityBundle {
        realm_id: event.require_realm_id().unwrap().clone(),
        genesis_event: event.clone(),
        genesis_commit: commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: arkret_wire::test_support::structural_service_resolution(),
        current_assertion: RealmAuthorityCurrentAssertion {
            realm_id: event.require_realm_id().unwrap().clone(),
            current_generation: 0,
            current_service_id: fixture::core_id(fixture::STATION_ID),
            last_handoff_ref: None,
            realm_stream_head: head.clone(),
            nonce: Base64UrlString::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            expires_at: time + jiff::SignedDuration::from_secs(60),
            signature: signature(DetachedSignatureContext::RealmAuthorityCurrentAssertion),
        },
    };
    let mut snapshot = RealmStateSnapshot {
        purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
        history_basis: None,
        snapshot_id: RealmSnapshotId::from_digest([3; 32]),
        realm_id: event.require_realm_id().unwrap().clone(),
        governance_generation: 0,
        visible_stream_heads: vec![head],
        current_state_entries: vec![],
        retention_and_history_floor: RetentionAndHistoryFloor {
            history_access: HistoryAccess::SinceJoin,
            stream_floors: vec![StreamHistoryFloor {
                stream_ref: commit.stream_ref.clone(),
                oldest_position: 0,
            }],
        },
        created_at: time,
        signature: signature(DetachedSignatureContext::RealmSnapshot),
    };
    let mut unsigned = serde_json::to_value(&snapshot).unwrap();
    unsigned.as_object_mut().unwrap().remove("snapshot_id");
    unsigned.as_object_mut().unwrap().remove("signature");
    snapshot.snapshot_id =
        arkret_sdk::RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(&unsigned).unwrap(),
        ));
    (
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate::new(
            intent,
            event,
            commit,
            arkret_sdk::DigestSuite::Sha256,
            root,
        )
        .unwrap(),
        snapshot,
    )
}

#[tokio::test]
async fn own_station_creator_vault_lock_session_aba_preserves_original_and_frozen_queue() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    use arkret_sdk::http_client::own_station_results::{
        OwnStationSessionSnapshot, OwnStationSessionSource, OwnStationStateClient,
    };
    struct Source(std::sync::Mutex<OwnStationSessionSnapshot>);
    impl OwnStationSessionSource for Source {
        fn snapshot(&self) -> arkret_sdk::http_client::Result<OwnStationSessionSnapshot> {
            Ok(self.0.lock().unwrap().clone())
        }
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ordinary-creator.json");
    let store = InksonOutboundStore::for_test_path(path.clone());
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    store
        .freeze_creator_intent(intent.clone(), submission)
        .await
        .unwrap();
    let expected = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    let (native, mut snapshot) = creator_acceptance(&intent);
    let payload: arkret_sdk::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&native.accepted_event().payload).unwrap())
            .unwrap();
    snapshot
        .current_state_entries
        .push(arkret_sdk::CurrentState::Value {
            selector: arkret_sdk::CurrentSelector::RealmGenesis,
            revision: arkret_sdk::CurrentRevision {
                commit_id: native.covering_commit().commit_id.clone(),
                stream_position: 0,
            },
            value: serde_json::to_value(&payload.object).unwrap(),
        });
    let mut unsigned = serde_json::to_value(&snapshot).unwrap();
    unsigned.as_object_mut().unwrap().remove("snapshot_id");
    unsigned.as_object_mut().unwrap().remove("signature");
    snapshot.snapshot_id =
        arkret_sdk::RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(&unsigned).unwrap(),
        ));
    let account = intent.owner_actor_id().as_account_id().unwrap().clone();
    let binding = arkret_sdk::StationConnectionBinding {
        service_id: account.station_id.clone(),
        base_url: "https://station.example/".into(),
        trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
    };
    let grant = arkret_wire::SessionGrantRef::new(
        account.station_id.clone(),
        arkret_wire::SessionGrantId::new("ak:session_grant:01904100-0000-7000-8000-000000000009")
            .unwrap(),
    );
    let session = |epoch| {
        OwnStationSessionSnapshot::new(
            binding.clone(),
            account.clone(),
            account.station_id.clone(),
            grant.clone(),
            epoch,
            "fixture-session".into(),
        )
        .unwrap()
    };
    let source = std::sync::Arc::new(Source(std::sync::Mutex::new(session(1))));
    let raw =
        arkret_sdk::http_client::ClientBuilder::new(url::Url::parse(&binding.base_url).unwrap())
            .auth(arkret_sdk::http_client::Auth::Bearer(
                "fixture-session".into(),
            ))
            .build()
            .unwrap();
    let client = OwnStationStateClient::new(raw.clone(), binding.clone(), source.clone()).unwrap();
    let cut = arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority::own_station(snapshot.clone(), payload.object.clone(), account.clone(), grant.clone(), 1, 1).unwrap();
    let accepted =
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate::new(
            &intent,
            native.accepted_event().clone(),
            native.covering_commit().clone(),
            native.digest_suite(),
            cut,
        )
        .unwrap();
    let original = std::fs::read(&path).unwrap();
    let lock = outbound_write_gate(OutboundLane::Standard).lock().await;
    let mut waiting = Box::pin(store.accept_creator_realm_guarded(
        expected.clone(),
        accepted.clone(),
        snapshot.clone(),
        Some(&client),
    ));
    assert!(futures_util::poll!(&mut waiting).is_pending());
    // Same holder/grant/origin after A -> replacement -> A is a new
    // provider session epoch. The old in-flight response cannot publish.
    *source.0.lock().unwrap() = session(2);
    *source.0.lock().unwrap() = session(3);
    drop(lock);
    assert!(waiting.await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(expected.clone())
    );
    let current = OwnStationStateClient::new(raw, binding, source).unwrap();
    let fresh_cut = arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority::own_station(snapshot.clone(), payload.object, account, grant, 3, 2).unwrap();
    let fresh_accepted =
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate::new(
            &intent,
            native.accepted_event().clone(),
            native.covering_commit().clone(),
            native.digest_suite(),
            fresh_cut,
        )
        .unwrap();
    reopened
        .accept_creator_realm_guarded(expected, fresh_accepted, snapshot, Some(&current))
        .await
        .unwrap();
    let restored = InksonOutboundStore::for_test_path(path)
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        restored.state(),
        arkret_wire::MlsCreatorBootstrapState::RealmAccepted
    );
    assert!(
        restored
            .accepted_create()
            .unwrap()
            .authority_root()
            .is_err()
    );
    // The fixture controls the SDK source lifecycle, without claiming an
    // HTTP issuer/signature proof. Real Bound-source reads are in Garth.
}

#[tokio::test]
async fn creator_acceptance_failure_keeps_intent_and_exact_queue_then_reopens() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let store = InksonOutboundStore::for_test_path(path.clone());
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    store
        .freeze_creator_intent(intent.clone(), submission.clone())
        .await
        .unwrap();
    assert!(matches!(
        crate::mls::send_gate::check_creator_plaintext_slot(&store, intent.effective_scope()).await,
        Err(crate::mls::send_gate::MlsSendGateBlocked::GenesisPending)
    ));
    let expected = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    let (accepted, snapshot) = creator_acceptance(&intent);
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .accept_creator_realm(expected.clone(), accepted.clone(), snapshot.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(expected.clone())
    );
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    reopened
        .accept_creator_realm(expected.clone(), accepted.clone(), snapshot.clone())
        .await
        .unwrap();
    let winner = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        winner.state(),
        arkret_wire::MlsCreatorBootstrapState::RealmAccepted
    );
    assert_eq!(winner.intent(), &intent);
    store
        .accept_creator_realm(expected.clone(), accepted.clone(), snapshot.clone())
        .await
        .unwrap();
    let mut changed = snapshot;
    changed.created_at += jiff::SignedDuration::from_secs(1);
    assert!(
        store
            .accept_creator_realm(expected, accepted, changed)
            .await
            .is_err()
    );
    let state = decode_snapshot(Some(&std::fs::read_to_string(path).unwrap())).unwrap();
    assert_eq!(state.creator_bootstrap_records, vec![winner]);
    assert_eq!(state.items.len(), 1);
    assert_eq!(state.items[0].request(), &submission.request);
}

async fn creator_rejection_fault_cut(
    directory: &std::path::Path,
    path: &std::path::Path,
    winner: &MlsCreatorBootstrapRecord,
    queued: &garth::QueuedSubmission,
) {
    let intent = winner.intent().clone();
    let create = winner.governance_evidence().unwrap().accepted_create();
    // Structural authority decision only: this branch verifies the
    // durable queue/diagnostic cut, not Station authentication.
    let rejected_path = directory.join("rejected.json");
    std::fs::copy(path, &rejected_path).unwrap();
    let rejected_vault = InksonOutboundStore::for_test_path(rejected_path.clone());
    let snapshot = match &winner {
        MlsCreatorBootstrapRecord::GenesisQueued {
            genesis_absence, ..
        } => (**genesis_absence).clone(),
        _ => panic!("expected queued creator"),
    };
    let absence =
        MlsCreatorBootstrapVerifiedAbsence::new(&intent, create.clone(), snapshot.clone()).unwrap();
    let reject_item = |queue: &mut garth::SendQueue| {
        let mut next = queue.snapshot();
        let item = next
            .items
            .iter_mut()
            .find(|item| item.event_id() == &queued.event_id)
            .unwrap();
        item.status = garth::SendQueueStatus::Failed;
        item.last_problem = Some(Box::new(arkret_wire::Problem::new(
            "capability_denied",
            403,
            "structural admission refusal",
        )));

        item.settled_at = Some(crate::clock::now_utc());
        *queue = garth::SendQueue::from_snapshot(next);
        Ok(())
    };
    let before = std::fs::read(&rejected_path).unwrap();
    assert!(rejected_vault.mutate_outbound(reject_item).await.is_err());
    assert_eq!(std::fs::read(&rejected_path).unwrap(), before);
    rejected_vault
        .remember_creator_absence((queued.event_id.clone(), absence))
        .unwrap();
    std::fs::create_dir(rejected_path.with_extension("json.tmp")).unwrap();
    assert!(rejected_vault.mutate_outbound(reject_item).await.is_err());
    assert_eq!(std::fs::read(&rejected_path).unwrap(), before);
    std::fs::remove_dir(rejected_path.with_extension("json.tmp")).unwrap();
    rejected_vault.mutate_outbound(reject_item).await.unwrap();
    let stopped = rejected_vault
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stopped.state(),
        arkret_wire::MlsCreatorBootstrapState::Rejected
    );
    assert_eq!(
        stopped.rejection().unwrap().reason_code(),
        "capability_denied"
    );
    let reopened = InksonOutboundStore::for_test_path(rejected_path.clone());
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(stopped.clone())
    );
    let mut root = create.authority_root().unwrap().clone();
    root.current_assertion.nonce =
        arkret_wire::Base64UrlString::new("BBBBBBBBBBBBBBBBBBBBBB").unwrap();
    let fresh_create =
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate::new(
            &intent,
            create.accepted_event().clone(),
            create.covering_commit().clone(),
            create.digest_suite(),
            root,
        )
        .unwrap();
    let fresh = MlsCreatorBootstrapVerifiedAbsence::new(&intent, fresh_create, snapshot).unwrap();
    let before = std::fs::read(&rejected_path).unwrap();
    std::fs::create_dir(rejected_path.with_extension("json.tmp")).unwrap();
    assert!(
        reopened
            .reopen_creator(stopped.clone(), fresh.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&rejected_path).unwrap(), before);
    std::fs::remove_dir(rejected_path.with_extension("json.tmp")).unwrap();
    reopened
        .reopen_creator(stopped.clone(), fresh.clone())
        .await
        .unwrap();
    let next = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        next.state(),
        arkret_wire::MlsCreatorBootstrapState::RealmAccepted
    );
    assert_eq!(next.intent(), &intent);
    assert_eq!(next.closed_attempts().len(), 1);
    assert_eq!(next.closed_attempts()[0].event_id(), &queued.event_id);
    assert!(next.epoch_zero().is_none());
    assert!(next.queued_genesis().is_none());
    let unit = winner.epoch_zero().unwrap();
    let mut old_cache: garth::mls::checkpoint::MlsLocalCheckpointEnvelope =
        serde_json::from_slice(unit.encrypted_private_state()).unwrap();
    let matches_cache = |cache: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
                         emitted: bool,
                         public: &[u8]| {
        crate::event_submit::creator_cache_belongs_to_closed_attempt(
            &next,
            cache,
            emitted,
            public,
            unit.ratchet_tree_bytes(),
        )
        .unwrap()
    };
    assert!(matches_cache(&old_cache, false, unit.group_info_bytes()));
    assert!(!matches_cache(&old_cache, true, unit.group_info_bytes()));
    assert!(!matches_cache(
        &old_cache,
        false,
        b"unrelated public material"
    ));
    old_cache.epoch = 1;
    assert!(!matches_cache(&old_cache, false, unit.group_info_bytes()));
    old_cache.epoch = 0;
    old_cache.group_state_event_id = Some(queued.event_id.clone());
    assert!(!matches_cache(&old_cache, false, unit.group_info_bytes()));

    let state = decode_snapshot(Some(&std::fs::read_to_string(&rejected_path).unwrap())).unwrap();
    assert!(
        !state
            .items
            .iter()
            .any(|item| item.event_id() == &queued.event_id)
    );
    let before = std::fs::read(&rejected_path).unwrap();
    reopened.reopen_creator(stopped, fresh).await.unwrap();
    assert_eq!(std::fs::read(&rejected_path).unwrap(), before);
}

async fn creator_quarantine_fault_cuts(
    directory: &std::path::Path,
    source: &std::path::Path,
    ready: &MlsCreatorBootstrapRecord,
    queued: &garth::QueuedSubmission,
    secrets: &dyn crate::secure_key_store::SecureKeyStore,
) {
    use arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapInvariant;
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(source).unwrap()).unwrap();
    for cut in ["record", "queue", "index", "duplicate"] {
        let path = directory.join(format!("quarantine-{cut}.json"));
        let mut damaged = original.clone();
        match cut {
            "record" => {
                damaged["creator_bootstrap_records"][0]["epoch_zero"]["encrypted_private_state"] =
                    serde_json::json!({"damaged": true})
            }
            "queue" => {
                let items = damaged["items"].as_array_mut().unwrap();
                let genesis = items
                    .iter_mut()
                    .find(|item| {
                        item["submission"]["event_id"]
                            == serde_json::to_value(&queued.event_id).unwrap()
                    })
                    .unwrap();
                genesis["submission"]["request"]["event"]["created_at"] =
                    serde_json::json!("2026-01-01T00:00:00.000Z");
            }
            "index" => damaged["creator_ready_index"] = serde_json::json!([]),
            _ => damaged["creator_bootstrap_records"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::to_value(ready).unwrap()),
        }
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        let raw = std::fs::read(&path).unwrap();
        let vault = InksonOutboundStore::for_test_path(path.clone());
        std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
        let error = vault
            .creator_record(
                ready.intent().owner_actor_id(),
                ready.intent().effective_scope(),
            )
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("quarantined durably"));
        assert_eq!(std::fs::read(&path).unwrap(), raw, "{cut}");
        std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
        assert!(
            vault
                .creator_record(
                    ready.intent().owner_actor_id(),
                    ready.intent().effective_scope()
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("quarantined durably")
        );
        let reopened = InksonOutboundStore::for_test_path(path.clone());
        let stopped = reopened
            .creator_record(
                ready.intent().owner_actor_id(),
                ready.intent().effective_scope(),
            )
            .await
            .unwrap()
            .unwrap();
        let diagnostic = stopped.quarantine_diagnostic().unwrap();
        assert_eq!(
            diagnostic.last_state(),
            arkret_wire::MlsCreatorBootstrapState::Ready
        );
        assert_eq!(diagnostic.event_id(), Some(&queued.event_id));
        assert_eq!(
            diagnostic.recovery_record(),
            &damaged["creator_bootstrap_records"][0]
        );
        assert_eq!(
            diagnostic.related_recovery_records().len(),
            usize::from(cut == "duplicate")
        );
        assert!(
            diagnostic
                .recovery_queue_items()
                .iter()
                .any(|item| item["submission"]["event_id"]
                    == serde_json::to_value(&queued.event_id).unwrap())
        );
        let state = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
        assert!(state.creator_ready_index.is_empty());
        assert!(state.items.iter().all(|item| item.status.is_terminal()));
        let frozen = std::fs::read(&path).unwrap();
        assert!(
            reopened
                .ensure_creator_automatic_replay_allowed(ready.intent().effective_scope())
                .await
                .is_err()
        );
        let mut control = serde_json::to_value(&state.items[0]).unwrap();
        control["submission"]["event_id"] = serde_json::to_value(arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [99; 32],
        ))
        .unwrap();
        control["submission"]["request"] = serde_json::json!({"commit_event": {
            "scope_ref": ready.intent().effective_scope(), "actor_id": ready.intent().owner_actor_id()
        }});
        assert!(creator_quarantine::belongs_to_attempt(
            &control,
            ready.intent(),
            diagnostic.recovery_record()
        ));
        control["submission"]["request"] = serde_json::json!({"events": [{"event": {
            "scope_ref": ready.intent().effective_scope(), "actor_id": ready.intent().owner_actor_id()
        }}]});
        assert!(creator_quarantine::belongs_to_attempt(
            &control,
            ready.intent(),
            diagnostic.recovery_record()
        ));
        control["submission"]["request"]["events"][0]["event"]["actor_id"] =
            serde_json::json!(null);
        assert!(!creator_quarantine::belongs_to_attempt(
            &control,
            ready.intent(),
            diagnostic.recovery_record()
        ));
        assert!(
            reopened
                .check_creator_ready_slot(ready.intent().effective_scope(), &queued.event_id)
                .await
                .is_err()
        );
        assert!(
            reopened
                .freeze_creator_intent(
                    ready.intent().clone(),
                    state
                        .items
                        .iter()
                        .find(|item| item.event_id() == ready.intent().scope_create_event_id())
                        .unwrap()
                        .submission
                        .clone()
                )
                .await
                .is_err()
        );
        assert!(reopened.publish_creator_ready(ready.clone()).await.is_err());
        assert!(
            reopened
                .mutate_outbound(|queue| {
                    queue.enqueue(queued.clone(), crate::clock::now_utc())?;
                    Ok(())
                })
                .await
                .is_err()
        );
        reopened
            .quarantine_creator(
                stopped.clone(),
                MlsCreatorBootstrapInvariant::SignedBytes,
                "replacement diagnostic forbidden".into(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            frozen,
            "terminal diagnostic was amended at {cut}"
        );
        assert_eq!(
            reopened
                .creator_record(
                    ready.intent().owner_actor_id(),
                    ready.intent().effective_scope()
                )
                .await
                .unwrap(),
            Some(stopped)
        );
    }
    for private_cut in ["ciphertext", "state_record"] {
        let path = directory.join(format!("quarantine-actual-private-{private_cut}.json"));
        let mut damaged = original.clone();
        let raw = &mut damaged["creator_bootstrap_records"][0];
        let original_private: Vec<u8> =
            serde_json::from_value(raw["epoch_zero"]["encrypted_private_state"].clone()).unwrap();
        let mut envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope =
            serde_json::from_slice(&original_private).unwrap();
        let authority = ready.intent().owner_actor_id().as_account_id().unwrap();
        let secret =
            crate::event_submit::original_creator_checkpoint_secret(ready, secrets, authority)
                .unwrap();
        if private_cut == "ciphertext" {
            let first = if envelope.ciphertext_hex.starts_with('0') {
                "1"
            } else {
                "0"
            };
            envelope.ciphertext_hex.replace_range(..1, first);
            assert!(garth::mls::checkpoint::decrypt_envelope(&envelope, &secret).is_err());
        } else {
            envelope = garth::mls::checkpoint::encrypt_state(
                &envelope.scope_key,
                &envelope.group_id,
                0,
                b"invalid MLS private state",
                &secret,
                &[19; 32],
            );
            assert!(garth::mls::checkpoint::decrypt_envelope(&envelope, &secret).is_ok());
            assert!(crate::mls::persistence::restore_envelope(&envelope, &secret, 0).is_err());
        }
        let private = serde_json::to_vec(&envelope).unwrap();
        raw["epoch_zero"]["encrypted_private_state"] = serde_json::to_value(&private).unwrap();
        raw["artifacts"]["private_state_binding"] = serde_json::to_value(
            arkret_wire::Hash::new(arkret_sdk::canonical::digest(
                ready
                    .queued_genesis()
                    .unwrap()
                    .signed_genesis()
                    .digest_suite(),
                &private,
            ))
            .unwrap(),
        )
        .unwrap();
        let retained: MlsCreatorBootstrapRecord = serde_json::from_value(raw.clone()).unwrap();
        retained.validate().unwrap();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let vault = InksonOutboundStore::for_test_path(path.clone());
        let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:9/".parse().unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let submitter = crate::event_submit::EventSubmitter::new(http).with_authority(
            ready
                .intent()
                .owner_actor_id()
                .as_account_id()
                .unwrap()
                .clone(),
        );
        let missing = crate::secure_key_store::MemorySecureKeyStore::new();
        assert!(
            submitter
                .restore_creator_artifacts_or_quarantine(&vault, &retained, &missing)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            vault
                .creator_record(
                    ready.intent().owner_actor_id(),
                    ready.intent().effective_scope()
                )
                .await
                .unwrap()
                .unwrap()
                .quarantine_diagnostic()
                .is_none()
        );
        std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
        assert!(
            submitter
                .restore_creator_artifacts_or_quarantine(&vault, &retained, secrets)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
        assert!(
            submitter
                .restore_creator_artifacts_or_quarantine(&vault, &retained, secrets)
                .await
                .unwrap_err()
                .to_string()
                .contains("quarantined")
        );
        let stopped = vault
            .creator_record(
                ready.intent().owner_actor_id(),
                ready.intent().effective_scope(),
            )
            .await
            .unwrap()
            .unwrap();
        let diagnostic = stopped.quarantine_diagnostic().unwrap();
        assert_eq!(
            diagnostic.invariant(),
            MlsCreatorBootstrapInvariant::PrivateMaterial
        );
        assert_eq!(
            diagnostic.recovery_record(),
            &damaged["creator_bootstrap_records"][0]
        );
        assert!(diagnostic.accepted_winner().is_some());
        let frozen = std::fs::read(&path).unwrap();
        assert!(
            submitter
                .restore_creator_artifacts_or_quarantine(&vault, &stopped, secrets)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), frozen);
    }
}

#[tokio::test]
async fn creator_pin_failure_and_stale_holder_keep_the_single_durable_cut() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    use arkret_models_collaboration::mls_creator_bootstrap::{
        MlsCreatorBootstrapDeviceAuthority, MlsCreatorBootstrapGovernanceEvidence,
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let store = InksonOutboundStore::for_test_path(path.clone());
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    store
        .freeze_creator_intent(intent.clone(), submission.clone())
        .await
        .unwrap();
    let initial = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    let (accepted, snapshot) = creator_acceptance(&intent);
    store
        .accept_creator_realm(initial, accepted.clone(), snapshot.clone())
        .await
        .unwrap();
    let expected = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    let now = accepted
        .authority_root()
        .unwrap()
        .current_assertion
        .signature
        .created_at;
    // These fixtures check atomic storage, not authenticated source evidence.
    let outcome: arkret_models_crypto::KeysQueryResponseBody = serde_json::from_value(serde_json::json!({
        "device_keys": [{"account_id": intent.owner_actor_id().as_account_id().unwrap(), "device_keys": {
            CREATOR_DEVICE: {"endpoint_bundle_id":crate::test_support::committed_event::endpoint_anchor().endpoint_auth_bundle.endpoint_bundle_id, "signer_evidence_id": "ak:signer_evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "trust_algorithms": [], "device_projection": {
                    "device_signing_key_did": format!("did:key:{}", arkret_sdk::ed25519_pubkey_to_did_key_multibase(ed25519_dalek::SigningKey::from_bytes(&[11; 32]).verifying_key().as_bytes())),
                    "hpke_key": "hpke-test", "device_authorize_event_id": intent.scope_create_event_id(),
                    "authorized_device_generation": 7, "device_status": "active",
                    "attested_at": arkret_sdk::canonical::format_timestamp_canonical(now), "expires_at": arkret_sdk::canonical::format_timestamp_canonical(now + jiff::SignedDuration::from_mins(5)),
                    "authorization_window": {"not_before": arkret_sdk::canonical::format_timestamp_canonical(now), "expires_at": null}
                }}
        }}], "device_generations": [{"account_id": intent.owner_actor_id().as_account_id().unwrap(),
            "generation_state": {"current_device_generation": 7}}]
    })).unwrap();
    let device =
        MlsCreatorBootstrapDeviceAuthority::from_self_keys_query(&intent, &outcome, now).unwrap();
    let evidence = MlsCreatorBootstrapGovernanceEvidence::new_device(
        &intent,
        accepted.clone(),
        snapshot.clone(),
        device,
    )
    .unwrap();
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .pin_creator_governance(expected.clone(), evidence.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(expected.clone())
    );
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    reopened
        .pin_creator_governance(expected.clone(), evidence.clone())
        .await
        .unwrap();
    store
        .pin_creator_governance(expected.clone(), evidence)
        .await
        .unwrap();
    let later_device = MlsCreatorBootstrapDeviceAuthority::from_self_keys_query(
        &intent,
        &outcome,
        now + jiff::SignedDuration::from_millis(1),
    )
    .unwrap();
    let later_evidence = MlsCreatorBootstrapGovernanceEvidence::new_device(
        &intent,
        accepted,
        snapshot,
        later_device,
    )
    .unwrap();
    assert!(
        store
            .pin_creator_governance(expected, later_evidence)
            .await
            .is_err()
    );
    let state = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    assert_eq!(
        state.creator_bootstrap_records[0].state(),
        arkret_wire::MlsCreatorBootstrapState::GovernanceResultPinned
    );
    assert_eq!(state.items.len(), 1);
    assert_eq!(state.items[0].request(), &submission.request);
    let expected = state.creator_bootstrap_records[0].clone();
    let evidence = expected.governance_evidence().unwrap();
    let private_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let authority = intent.owner_actor_id().as_account_id().unwrap();
    let _scope_guard = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        authority,
        intent.creator_device_id(),
    )));
    crate::secure_key_store::store_signing_seed(&private_store, &[11; 32]).unwrap();
    let device_secret = creator_protection::checkpoint_secret(
        &private_store,
        authority,
        intent.creator_device_id(),
    )
    .unwrap();
    let (private, summary) = crate::mls::runtime::generate_creator_epoch_zero(
        intent.effective_scope(),
        authority,
        intent.creator_device_id(),
        evidence.governance_binding(),
        &device_secret,
        Some(
            &evidence
                .creator_device_authority()
                .unwrap()
                .projection()
                .device_authorize_event_id,
        ),
    )
    .unwrap();
    let unsigned =
        crate::mls::runtime::freeze_creator_genesis_core(&intent, evidence, &summary).unwrap();
    assert_eq!(unsigned.actor_id, *intent.owner_actor_id());
    let unit =
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapEpochZero::new(
            &intent,
            evidence,
            serde_json::to_vec(&private).unwrap(),
            summary.group_info_bytes.clone(),
            summary.ratchet_tree_bytes.clone(),
            unsigned.clone(),
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        reopened
            .persist_creator_epoch_zero(expected.clone(), unit.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(expected.clone())
    );
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    reopened
        .persist_creator_epoch_zero(expected.clone(), unit.clone())
        .await
        .unwrap();
    let epoch_record = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        epoch_record.state(),
        arkret_wire::MlsCreatorBootstrapState::Epoch0StatePersisted
    );
    let (_, restored_summary) = crate::mls::runtime::restore_creator_epoch_zero(
        epoch_record.epoch_zero().unwrap(),
        &intent,
        &device_secret,
    )
    .unwrap();
    assert_eq!(restored_summary.group_info_bytes, summary.group_info_bytes);
    assert_eq!(
        restored_summary.ratchet_tree_bytes,
        summary.ratchet_tree_bytes
    );
    assert!(
        crate::mls::runtime::restore_creator_epoch_zero(&unit, &intent, "foreign-device-secret")
            .is_err()
    );
    store
        .persist_creator_epoch_zero(expected, unit)
        .await
        .unwrap();
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [11; 32],
        "did:web:alice.example",
        intent.creator_signer_method().as_str(),
    );
    let mut signed = unsigned;
    signer
        .sign_envelope_with_context(
            &mut signed,
            crate::event_signer::ProducerProofContext::new()
                .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        reopened
            .queue_creator_genesis(epoch_record.clone(), signed.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(epoch_record.clone())
    );
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    let queued = reopened
        .queue_creator_genesis(epoch_record.clone(), signed.clone())
        .await
        .unwrap();
    store
        .queue_creator_genesis(epoch_record.clone(), signed.clone())
        .await
        .unwrap();
    let winner = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        winner.state(),
        arkret_wire::MlsCreatorBootstrapState::GenesisQueued
    );
    let stored = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    assert_eq!(stored.items.len(), 2);
    assert_eq!(
        stored
            .items
            .iter()
            .find(|item| item.event_id() == &queued.event_id)
            .unwrap()
            .request(),
        &queued.request
    );
    let mut changed = signed;
    let mut proof = changed.producer_proof.clone().unwrap();
    proof.created_at += jiff::SignedDuration::from_millis(1);
    changed.attach_proof(proof);
    assert!(
        store
            .queue_creator_genesis(epoch_record, changed)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(winner.clone())
    );
    let create = winner.governance_evidence().unwrap().accepted_create();
    // Structural acceptance fixture. Live authentication belongs to the
    // exact verified query, not this durable adapter fault test.
    let mut commit = create.covering_commit().clone();
    commit.stream_position += 1;
    commit.previous_commit_ref = Some(create.covering_commit().commit_id.clone());
    commit.event_ref = queued.event_id.clone();
    let accepted = arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedGenesis::new(
        &intent, winner.queued_genesis().unwrap(),
        arkret_wire::CommittedEventFullView { commit: commit.clone(), event: winner.queued_genesis().unwrap().signed_genesis().event().clone() },
        create.authority_root().unwrap().clone()).unwrap();
    crate::event_submit::verify_creator_genesis_producer(&winner, &accepted).unwrap();
    Box::pin(creator_rejection_fault_cut(
        directory.path(),
        &path,
        &winner,
        &queued,
    ))
    .await;
    {
        let rival_path = directory.path().join("rival.json");
        std::fs::copy(&path, &rival_path).unwrap();
        let rival_vault = InksonOutboundStore::for_test_path(rival_path.clone());
        let evidence = winner.governance_evidence().unwrap();
        let (rival_private, rival_summary) = crate::mls::runtime::generate_creator_epoch_zero(
            intent.effective_scope(),
            authority,
            intent.creator_device_id(),
            evidence.governance_binding(),
            &device_secret,
            Some(
                &evidence
                    .creator_device_authority()
                    .unwrap()
                    .projection()
                    .device_authorize_event_id,
            ),
        )
        .unwrap();
        let mut rival_event =
            crate::mls::runtime::freeze_creator_genesis_core(&intent, evidence, &rival_summary)
                .unwrap();
        signer
            .sign_envelope_with_context(
                &mut rival_event,
                crate::event_signer::ProducerProofContext::new()
                    .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
            )
            .unwrap();
        assert_ne!(rival_event.event_id(), &queued.event_id);
        let mut rival_commit = commit.clone();
        rival_commit.event_ref = rival_event.event_id().clone();
        // Shape-only Commit; authority authentication is the query's job.
        let rival_winner =
            arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapWinner::new(
                &winner,
                arkret_wire::CommittedEventFullView {
                    event: rival_event.event().clone(),
                    commit: rival_commit,
                },
                create.authority_root().unwrap().clone(),
            )
            .unwrap();
        let before = std::fs::read(&rival_path).unwrap();
        std::fs::create_dir(rival_path.with_extension("json.tmp")).unwrap();
        assert!(
            rival_vault
                .supersede_creator(winner.clone(), rival_winner.clone())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&rival_path).unwrap(), before);
        assert_eq!(
            rival_vault
                .creator_record(intent.owner_actor_id(), intent.effective_scope())
                .await
                .unwrap(),
            Some(winner.clone())
        );
        std::fs::remove_dir(rival_path.with_extension("json.tmp")).unwrap();
        rival_vault
            .supersede_creator(winner.clone(), rival_winner.clone())
            .await
            .unwrap();
        let terminal = rival_vault
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            terminal.state(),
            arkret_wire::MlsCreatorBootstrapState::Superseded
        );
        assert_eq!(terminal.superseded_winner(), Some(&rival_winner));
        let state = decode_snapshot(Some(&std::fs::read_to_string(&rival_path).unwrap())).unwrap();
        assert_eq!(state.items.len(), 1);
        assert!(
            !state
                .items
                .iter()
                .any(|item| item.event_id() == &queued.event_id)
        );
        assert!(state.creator_ready_index.is_empty());
        let before = std::fs::read(&rival_path).unwrap();
        rival_vault
            .supersede_creator(winner.clone(), rival_winner)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&rival_path).unwrap(), before);
        assert!(
            rival_vault
                .queue_creator_genesis(
                    winner.clone(),
                    winner.queued_genesis().unwrap().signed_genesis().clone()
                )
                .await
                .is_err()
        );
        assert!(
            rival_vault
                .check_creator_artifact_candidate(rival_event.event())
                .await
                .is_err()
        );
        assert!(
            rival_vault
                .check_creator_artifact_candidate(
                    winner.queued_genesis().unwrap().signed_genesis().event()
                )
                .await
                .is_err()
        );
        assert!(
            rival_vault
                .mutate_outbound(
                    |queue| queue.enqueue(queued.clone(), arkret_canonical::Timestamp::now())
                )
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&rival_path).unwrap(), before);
        let current = arkret_wire::MlsGroupValue {
            effective_scope: intent.effective_scope().clone(),
            genesis_event_ref: rival_event.event_id().clone(),
            cipher_suite: arkret_wire::NonEmptyString::new(
                "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            )
            .unwrap(),
            current_mls_commit_event_ref: rival_event.event_id().clone(),
            epoch: 0,
            current_key_access_revision: 0,
            covered_key_access_revision: 0,
            public_tree_ref: arkret_sdk::BlobRef::new(format!(
                "ak:blob:{}",
                arkret_sdk::canonical::digest(
                    arkret_sdk::DigestSuite::Sha256,
                    &rival_summary.ratchet_tree_bytes
                )
            ))
            .unwrap(),
        };
        let losing_group =
            crate::mls::persistence::restore_envelope(&private, &device_secret, 0).unwrap();
        assert!(
            crate::mls::send_gate::validate_superseded_private_group(
                &terminal,
                &losing_group,
                &current
            )
            .is_err()
        );
        // Independently acquired winning private material can recover the
        // scope; it never changes the losing transaction to ready.
        let recovered_group =
            crate::mls::persistence::restore_envelope(&rival_private, &device_secret, 0).unwrap();
        crate::mls::send_gate::validate_superseded_private_group(
            &terminal,
            &recovered_group,
            &current,
        )
        .unwrap();
        assert_eq!(
            rival_vault
                .check_creator_ready_slot(intent.effective_scope(), &current.genesis_event_ref)
                .await
                .unwrap(),
            Some(terminal)
        );
    }

    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .accept_creator_genesis(winner.clone(), accepted.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(winner.clone())
    );
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    store
        .accept_creator_genesis(winner.clone(), accepted.clone())
        .await
        .unwrap();
    reopened
        .accept_creator_genesis(winner, accepted)
        .await
        .unwrap();
    let final_state = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    assert_eq!(
        final_state.creator_bootstrap_records[0].state(),
        arkret_wire::MlsCreatorBootstrapState::GenesisAccepted
    );
    assert_eq!(final_state.items.len(), 2);
    let item = final_state
        .items
        .iter()
        .find(|item| item.event_id() == &queued.event_id)
        .unwrap();
    assert_eq!(item.status, garth::SendQueueStatus::Committed);
    assert_eq!(item.commit(), Some(&commit));
    assert!(item.settled_at.is_some());
    // Generic queue compaction cannot delete a retained acceptance item.
    assert!(
        store
            .mutate_outbound(|queue| Ok(queue.compact_terminal_before(
                arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours((1) * 24)
            )))
            .await
            .is_err()
    );
    assert_eq!(
        reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap()
            .unwrap(),
        final_state.creator_bootstrap_records[0]
    );
    let accepted_record = final_state.creator_bootstrap_records[0].clone();
    assert!(
        crate::mls::creator_bootstrap::creator_record_needs_background_resume(&accepted_record)
    );
    let artifacts = crate::event_submit::restored_creator_artifacts(
        &accepted_record,
        &private_store,
        authority,
    )
    .unwrap();
    assert!(
        store
            .check_creator_ready_slot(intent.effective_scope(), &queued.event_id)
            .await
            .is_err()
    );
    for ready_cut in [false, true] {
        let before_record = reopened
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap()
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
        let failed = if ready_cut {
            store.publish_creator_ready(before_record.clone()).await
        } else {
            store
                .converge_creator_artifacts(before_record.clone(), artifacts.clone())
                .await
        };
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            reopened
                .creator_record(intent.owner_actor_id(), intent.effective_scope())
                .await
                .unwrap(),
            Some(before_record.clone())
        );
        assert!(
            reopened
                .check_creator_ready_slot(intent.effective_scope(), &queued.event_id)
                .await
                .is_err()
        );
        std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
        if ready_cut {
            reopened.publish_creator_ready(before_record).await.unwrap();
        } else {
            reopened
                .converge_creator_artifacts(before_record, artifacts.clone())
                .await
                .unwrap();
        }
    }
    let ready = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ready.state(), arkret_wire::MlsCreatorBootstrapState::Ready);
    assert!(!crate::mls::creator_bootstrap::creator_record_needs_background_resume(&ready));
    assert_eq!(ready.epoch_zero(), accepted_record.epoch_zero());
    assert_eq!(ready.accepted_genesis(), accepted_record.accepted_genesis());
    assert_eq!(ready.artifacts(), Some(&artifacts));
    let before = std::fs::read(&path).unwrap();
    reopened.publish_creator_ready(ready.clone()).await.unwrap();
    reopened
        .check_creator_ready_slot(intent.effective_scope(), &queued.event_id)
        .await
        .unwrap();
    assert!(
        reopened
            .check_creator_ready_slot(intent.effective_scope(), intent.scope_create_event_id())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let mut state = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    // A cold client may restore an advanced private group before its
    // independently verified Realm baseline. Keep the terminal creator and
    // checkpoint intact while current evidence is unavailable.
    {
        let account = crate::test_support::AccountFixture::new("did:web:alice.example")
            .station(authority.station_id.as_str())
            .device(intent.creator_device_id().as_str())
            .build();
        assert_eq!(&account.authority, authority);
        let mut local = crate::state::LocalStateStore::with_path(
            directory.path().join("cold-ready-account.json"),
        );
        local.switch_active_account(&account).unwrap();
        let mut group =
            crate::mls::persistence::restore_envelope(&private, &device_secret, 0).unwrap();
        let peer = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
            intent.owner_actor_id().clone(),
            arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000009".to_owned())
                .unwrap(),
        )
        .unwrap();
        let claimed = crate::test_support::claimed_mls_key_package(
            peer.key_package_record().unwrap(),
            1_760_000_000_091,
        );
        let binding = arkret_sdk::MlsGovernanceBindingPayload::new(
            intent.effective_scope().clone(),
            Some(queued.event_id.clone()),
            0,
            1,
            0,
        )
        .unwrap();
        let add = group
            .add_member_with_governance_binding(&claimed, &binding)
            .unwrap();
        let accepted_commit = crate::test_support::accepted_mls_commit(
            intent.effective_scope(),
            intent.owner_actor_id().clone(),
            &add.commit,
            queued.event_id.clone(),
            0x71,
            group
                .pending_public_group_state_bytes(&add.commit, &binding)
                .unwrap(),
        );
        group
            .install_recovered_own_commit(&accepted_commit, &queued.event_id)
            .unwrap();
        assert_eq!(group.epoch(), 1);
        group
            .install_test_leaf_bindings(vec![
                group.local_endpoint_identity(),
                peer.endpoint_identity(),
            ])
            .unwrap();
        let advanced = garth::mls::checkpoint::encrypt_state(
            intent.effective_scope().effective_scope_key().unwrap(),
            intent.mls_group_id().as_str(),
            group.epoch(),
            &serde_json::to_vec(&group.export_state_record().unwrap()).unwrap(),
            &device_secret,
            &[31; 16],
        );
        local
            .save_mls_checkpoint_for_scope(intent.effective_scope(), advanced.clone())
            .unwrap();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(local));
        let read = shared.clone();
        let write = shared.clone();
        let handle = crate::runtime::input::StateStoreHandle::new(
            move |callback| callback(&read.lock().unwrap()),
            move |callback| callback(&mut write.lock().unwrap()),
        );
        let pending = crate::mls::creator_bootstrap::verify_ready_creator_scope(&handle, &ready)
            .await
            .unwrap_err();
        assert!(
            pending.to_string().contains("installed Realm baseline"),
            "{pending}"
        );
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .mls_checkpoint_for_scope(intent.effective_scope()),
            Some(advanced),
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            reopened
                .creator_record(intent.owner_actor_id(), intent.effective_scope())
                .await
                .unwrap(),
            Some(ready.clone())
        );
    }
    assert_eq!(
        state.creator_ready_index,
        vec![ready.ready_receipt().unwrap().clone()]
    );
    assert_eq!(
        state.commit_position,
        ready.ready_receipt().unwrap().ready_commit_position()
    );
    Box::pin(creator_quarantine_fault_cuts(
        directory.path(),
        &path,
        &ready,
        &queued,
        &private_store,
    ))
    .await;
    state.creator_ready_index.clear();
    assert!(encode_snapshot(&state).is_err());
}

#[tokio::test]
async fn creator_native_record_requires_the_original_device_secret_without_plaintext_fallback() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    let authority = intent.owner_actor_id().as_account_id().unwrap();
    let secrets = std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new());
    let _scope_guard = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        authority,
        intent.creator_device_id(),
    )));
    let store = InksonOutboundStore {
        lane: OutboundLane::Standard,
        creator_decision: Default::default(),
        path: path.clone(),
        protection: Some((authority.clone(), secrets.clone())),
    };
    assert!(
        store
            .freeze_creator_intent(intent.clone(), submission.clone())
            .await
            .is_err()
    );
    assert!(!path.exists());
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[13; 32]).unwrap();
    store
        .freeze_creator_intent(intent.clone(), submission.clone())
        .await
        .unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(
        value["creator_bootstrap_records"][0]
            .get("intent")
            .is_none()
    );
    assert!(
        value["creator_bootstrap_records"][0]
            .get("ciphertext")
            .is_some()
    );
    let frozen = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    // Generic queue reads and writes use the same protected-record codec.
    store
        .mutate_outbound(|queue| {
            assert_eq!(queue.items().len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[14; 32]).unwrap();
    assert!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[13; 32]).unwrap();
    assert_eq!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(frozen.clone())
    );
    let (accepted, snapshot) = creator_acceptance(&intent);
    store
        .accept_creator_realm(frozen, accepted, snapshot)
        .await
        .unwrap();
    let protected = std::fs::read_to_string(&path).unwrap();
    let opened = creator_protection::open_records(&protected, authority, secrets.as_ref()).unwrap();
    let mut typed_damage: serde_json::Value = serde_json::from_str(&opened).unwrap();
    // Keep page integrity valid while breaking the binding to this
    // intent. A malformed manifest is rejected before vault encryption.
    let manifest = &mut typed_damage["creator_bootstrap_records"][0]["genesis_absence"]["manifest"];
    manifest["governance_generation"] = serde_json::json!("1");
    let basis =
        arkret_sdk::canonical::unsigned_value(&*manifest, &["signature", "snapshot_id"]).unwrap();
    manifest["snapshot_id"] = serde_json::json!(arkret_sdk::RealmSnapshotId::from_digest(
        arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(&basis).unwrap()
        )
    ));
    let encoded_damage = creator_protection::protect_records(
        &serde_json::to_string(&typed_damage).unwrap(),
        authority,
        secrets.as_ref(),
    )
    .unwrap();
    std::fs::write(&path, &encoded_damage).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), encoded_damage);
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .is_err()
    );
    let quarantined = store
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert!(quarantined.quarantine_diagnostic().is_some());
    assert_eq!(
        quarantined
            .quarantine_diagnostic()
            .unwrap()
            .recovery_record(),
        &typed_damage["creator_bootstrap_records"][0]
    );
    let ciphertext = std::fs::read_to_string(&path).unwrap();
    assert!(!ciphertext.contains("genesis_absence"));
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[14; 32]).unwrap();
    assert!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ciphertext);
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[13; 32]).unwrap();
    // Old development plaintext is rejected rather than silently adopted.
    let plaintext =
        creator_protection::open_records(&ciphertext, authority, secrets.as_ref()).unwrap();
    std::fs::write(&path, plaintext).unwrap();
    assert!(
        store
            .creator_record(intent.owner_actor_id(), intent.effective_scope())
            .await
            .is_err()
    );
}

fn discussion_candidate(
    realm: &arkret_sdk::RealmId,
    strand: Option<&arkret_sdk::StrandId>,
    tick: i64,
) -> garth::QueuedSubmission {
    let operation = match strand {
        Some(strand) => crate::operation::ak_ops::realm_set_default_strand(
            realm.as_str(),
            "did:web:alice.example",
            strand.as_str(),
        )
        .unwrap(),
        None => crate::operation::ak_ops::initial_default_discussion_strand_create(
            realm.as_str(),
            "did:web:alice.example",
        )
        .unwrap(),
    }
    .build_sdk_event("inkson")
    .unwrap();
    let mut event = operation
        .intent()
        .clone()
        .with_created_at(
            arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000 + tick)
                .ok()
                .unwrap(),
        )
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    event
        .sign_ed25519(
            "did:web:alice.example",
            format!("did:web:alice.example#{CREATOR_DEVICE}"),
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap();
    crate::event_submit::event_submission(&event).unwrap()
}

// Shape-only receipts exercise holder storage; live Station tests verify
// authenticated acceptance before product initialization can advance.
fn settle_discussion_test_item(state: &mut DurableOutboundState, id: &arkret_sdk::EventId) {
    use arkret_models_kernel::authority_commit::*;
    let (base, _) = creator_acceptance(state.creator_bootstrap_records[0].intent());
    let item = state
        .items
        .iter_mut()
        .find(|item| item.event_id() == id)
        .unwrap();
    let mut commit = base.covering_commit().clone();
    match &item.submission.request {
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
            let mut previous = None;
            let commits = unit
                .events
                .iter()
                .enumerate()
                .map(|(index, event)| {
                    commit.event_ref = event.event.event_id.clone();
                    commit.commit_id =
                        arkret_sdk::StreamCommitId::from_digest([index as u8 + 10; 32]);
                    commit.stream_position = index as u64;
                    commit.previous_commit_ref = previous.clone();
                    previous = Some(commit.commit_id.clone());
                    commit.clone()
                })
                .collect();
            item.submission
                .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                    OrdinaryRealmBootstrapAcceptanceOutcome {
                        unit_kind: unit.unit_kind,
                        status: AggregateAcceptanceStatus::Committed,
                        commits,
                    },
                ))
                .unwrap();
        }
        SelfAuthoritySubmitRequestBody::Event(event) => {
            commit.event_ref = event.event.event_id.clone();
            item.submission
                .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Committed,
                    commit,
                })
                .unwrap();
        }
        _ => panic!("unexpected discussion test item"),
    }
    item.status = garth::SendQueueStatus::Committed;
    item.settled_at = Some(crate::clock::now_utc());
}

#[tokio::test]
async fn creator_discussion_vault_failure_and_reopen_preserve_one_original() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let store = InksonOutboundStore::for_test_path(path.clone());
    let (intent, create) = creator_fixture(CREATOR_DEVICE);
    let realm = intent.effective_scope().require_realm_id().unwrap().clone();
    store
        .freeze_realm_creator_intent(intent.clone(), create.clone())
        .await
        .unwrap();
    let candidate = discussion_candidate(&realm, None, 0);
    assert!(
        store
            .freeze_creator_discussion_step(
                &realm,
                CreatorDiscussionStep::Create,
                candidate.clone()
            )
            .await
            .is_err()
    );
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &create.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        store
            .freeze_creator_discussion_step(
                &realm,
                CreatorDiscussionStep::Create,
                candidate.clone()
            )
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    assert!(
        reopened
            .creator_discussion_submission(&realm, CreatorDiscussionStep::Create)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reopened
            .freeze_creator_discussion_step(
                &realm,
                CreatorDiscussionStep::Create,
                candidate.clone()
            )
            .await
            .unwrap(),
        candidate
    );
    let strand = arkret_sdk::StrandId::from_event_id(&candidate.event_id);
    let selector = discussion_candidate(&realm, Some(&strand), 2);
    assert!(
        reopened
            .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Select, selector.clone())
            .await
            .is_err()
    );
    reopened
        .mutate_state(|state| {
            settle_discussion_test_item(state, &candidate.event_id);
            Ok(())
        })
        .await
        .unwrap();
    reopened
        .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Select, selector.clone())
        .await
        .unwrap();
    assert_eq!(
        InksonOutboundStore::for_test_path(path.clone())
            .creator_discussion_submission(&realm, CreatorDiscussionStep::Select)
            .await
            .unwrap()
            .unwrap()
            .request,
        selector.request
    );
    let before = std::fs::read(&path).unwrap();
    assert!(
        reopened
            .mutate_outbound(|queue| {
                queue.compact_terminal_before(
                    crate::clock::now_utc() + jiff::SignedDuration::from_secs(1),
                );
                Ok(())
            })
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[tokio::test]
async fn creator_discussion_completed_receipts_remain_readable_when_new_writes_are_blocked() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let store = InksonOutboundStore::for_test_path(path.clone());
    let (intent, create) = creator_fixture(CREATOR_DEVICE);
    let realm = intent.effective_scope().require_realm_id().unwrap().clone();
    store
        .freeze_realm_creator_intent(intent, create.clone())
        .await
        .unwrap();
    assert!(
        store
            .completed_creator_discussion(&realm)
            .await
            .unwrap()
            .is_none()
    );
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &create.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let discussion = discussion_candidate(&realm, None, 30);
    store
        .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Create, discussion.clone())
        .await
        .unwrap();
    let strand = arkret_sdk::StrandId::from_event_id(&discussion.event_id);
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &discussion.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let selection = discussion_candidate(&realm, Some(&strand), 31);
    store
        .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Select, selection.clone())
        .await
        .unwrap();
    assert!(
        store
            .completed_creator_discussion(&realm)
            .await
            .unwrap()
            .is_none()
    );
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &selection.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert_eq!(
        InksonOutboundStore::for_test_path(path.clone())
            .completed_creator_discussion(&realm)
            .await
            .unwrap(),
        Some(strand)
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn creator_discussion_independent_writers_join_the_original_public_event() {
    let _creator_watch = creator_watch_test_gate().blocking_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("standard.json");
    let (intent, create) = creator_fixture(CREATOR_DEVICE);
    let realm = intent.effective_scope().require_realm_id().unwrap().clone();
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let store = InksonOutboundStore::for_test_path(path.clone());
            store
                .freeze_realm_creator_intent(intent, create.clone())
                .await
                .unwrap();
            store
                .mutate_state(|state| {
                    settle_discussion_test_item(state, &create.event_id);
                    Ok(())
                })
                .await
                .unwrap();
        });
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let candidates = [
        discussion_candidate(&realm, None, 10),
        discussion_candidate(&realm, None, 11),
    ];
    let writers = candidates.map(|candidate| {
        let path = path.clone();
        let realm = realm.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(
                    InksonOutboundStore::for_test_path(path).freeze_creator_discussion_step(
                        &realm,
                        CreatorDiscussionStep::Create,
                        candidate,
                    ),
                )
                .unwrap()
        })
    });
    let [left, right] = writers.map(|writer| writer.join().unwrap());
    assert_eq!(left, right);
    let state = decode_snapshot(Some(&std::fs::read_to_string(path).unwrap())).unwrap();
    assert_eq!(state.items.len(), 2);
    assert_eq!(
        state
            .discussion_submission(&realm, CreatorDiscussionStep::Create)
            .unwrap()
            .unwrap(),
        left
    );
}

#[tokio::test]
async fn creator_discussion_rejects_scope_signer_and_selection_substitution() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = tempfile::tempdir().unwrap();
    let store = InksonOutboundStore::for_test_path(directory.path().join("standard.json"));
    let (intent, create) = creator_fixture(CREATOR_DEVICE);
    let realm = intent.effective_scope().require_realm_id().unwrap().clone();
    store
        .freeze_realm_creator_intent(intent, create.clone())
        .await
        .unwrap();
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &create.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let candidate = discussion_candidate(&realm, None, 20);
    let unrelated = discussion_candidate(&crate::test_support::realm_id(FIXTURE_REALM), None, 21);
    assert!(
        store
            .freeze_creator_discussion_step(
                &realm,
                CreatorDiscussionStep::Create,
                unrelated.clone()
            )
            .await
            .is_err()
    );
    let mut bad = serde_json::to_value(&candidate).unwrap();
    bad["request"]["event"]["producer_proof"]["verification_method"] =
        serde_json::json!("did:web:alice.example#other-device");
    let bad = serde_json::from_value(bad).unwrap();
    assert!(
        store
            .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Create, bad)
            .await
            .is_err()
    );
    store
        .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Create, candidate.clone())
        .await
        .unwrap();
    store
        .mutate_state(|state| {
            settle_discussion_test_item(state, &candidate.event_id);
            Ok(())
        })
        .await
        .unwrap();
    let wrong = discussion_candidate(
        &realm,
        Some(&arkret_sdk::StrandId::from_event_id(&unrelated.event_id)),
        22,
    );
    assert!(
        store
            .freeze_creator_discussion_step(&realm, CreatorDiscussionStep::Select, wrong)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn creator_intent_and_create_queue_survive_reopen_together() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let directory = std::env::temp_dir().join(format!(
        "inkson-creator-intent-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let path = directory.join("standard.json");
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    InksonOutboundStore::for_test_path(path.clone())
        .freeze_creator_intent(intent.clone(), submission.clone())
        .await
        .unwrap();
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    assert_eq!(
        reopened
            .creator_intent(intent.owner_actor_id(), intent.effective_scope())
            .await
            .unwrap(),
        Some(intent.clone())
    );
    reopened
        .freeze_creator_intent(intent.clone(), submission.clone())
        .await
        .unwrap();
    // Generic queue writes must preserve the closed selector even when they
    // only know the retry ledger, and must not create a second create unit.
    reopened
        .mutate_outbound(|queue| {
            queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
            Ok(())
        })
        .await
        .unwrap();
    let snapshot = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    assert_eq!(
        snapshot.creator_bootstrap_records,
        vec![MlsCreatorBootstrapRecord::new(intent).unwrap()]
    );
    assert_eq!(snapshot.items.len(), 2);
    assert_eq!(snapshot.items[0].request(), &submission.request);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn independent_native_creator_holders_keep_one_immutable_intent() {
    let _creator_watch = creator_watch_test_gate().blocking_lock();
    let directory = std::env::temp_dir().join(format!(
        "inkson-creator-race-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let path = directory.join("standard.json");
    let (left_intent, left_submission) = creator_fixture(CREATOR_DEVICE);
    let (right_intent, right_submission) =
        creator_fixture("ak:device:01904100-0000-7000-8000-000000000002");
    assert_eq!(
        left_intent.effective_scope(),
        right_intent.effective_scope()
    );
    let contenders = [
        (left_intent, left_submission),
        (right_intent, right_submission),
    ];
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let threads = contenders.clone().map(|(intent, submission)| {
        let path = path.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(mutate_state_in_file(&path, None, |state| {
                    state.freeze_creator_intent(intent, submission)
                }))
        })
    });
    let outcomes = threads.map(|thread| thread.join().unwrap());
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    let reopened = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    assert_eq!(reopened.creator_bootstrap_records.len(), 1);
    assert_eq!(reopened.items.len(), 1);
    let winner = outcomes.iter().position(|result| result.is_ok()).unwrap();
    assert_eq!(
        *reopened.creator_bootstrap_records[0].intent(),
        contenders[winner].0
    );
    assert_eq!(reopened.items[0].request(), &contenders[winner].1.request);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn creator_intent_failure_never_publishes_half_a_create() {
    let _creator_watch = creator_watch_test_gate().lock().await;
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    assert!(
        mutate_state_in_store(
            &RefusingStore,
            "inkson.outbound.v1::creator.standard",
            |state| state.freeze_creator_intent(intent.clone(), submission.clone())
        )
        .await
        .is_err()
    );
    let directory = std::env::temp_dir().join(format!(
        "inkson-creator-fault-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let path = directory.join("standard.json");
    mutate_queue_in_file(&path, |queue| {
        queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
        Ok(())
    })
    .await
    .unwrap();
    let committed = std::fs::read_to_string(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        mutate_state_in_file(&path, None, |state| state
            .freeze_creator_intent(intent, submission))
        .await
        .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), committed);
    let reopened = decode_snapshot(Some(&committed)).unwrap();
    assert!(reopened.creator_bootstrap_records.is_empty());
    assert_eq!(reopened.items.len(), 1);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn creator_intent_rejects_substituted_queue_and_duplicate_key() {
    let (intent, submission) = creator_fixture(CREATOR_DEVICE);
    let mut snapshot = DurableOutboundState::default();
    assert!(
        snapshot
            .freeze_creator_intent(intent.clone(), fixture_submission(0))
            .is_err()
    );
    snapshot
        .freeze_creator_intent(intent.clone(), submission)
        .unwrap();
    snapshot
        .creator_bootstrap_records
        .push(MlsCreatorBootstrapRecord::new(intent).unwrap());
    assert!(encode_snapshot(&snapshot).is_err());
    snapshot.creator_bootstrap_records.pop();
    snapshot.items.clear();
    assert!(encode_snapshot(&snapshot).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
type StoreFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type StoreFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn independent_native_queue_handles_serialize_the_whole_durable_mutation() {
    use std::sync::mpsc;
    use std::time::Duration;

    let directory = std::env::temp_dir().join(format!(
        "inkson-outbound-lock-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("queue.json");
    let (first_entered, observe_first) = mpsc::channel();
    let (release_first, first_release) = mpsc::channel();
    let (second_started, observe_second_start) = mpsc::channel();
    let (second_entered, observe_second) = mpsc::channel();
    let first_path = path.clone();
    let first = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(mutate_queue_in_file(&first_path, |queue| {
                first_entered.send(()).unwrap();
                first_release.recv_timeout(Duration::from_secs(10)).unwrap();
                queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
                Ok(())
            }))
    });
    observe_first.recv_timeout(Duration::from_secs(10)).unwrap();
    let second_path = path.clone();
    let second = std::thread::spawn(move || {
        second_started.send(()).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(mutate_queue_in_file(&second_path, |queue| {
                second_entered.send(()).unwrap();
                queue.enqueue(fixture_submission(1), crate::clock::now_utc())?;
                Ok(())
            }))
    });
    observe_second_start
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    let entered_before_first_commit = observe_second
        .recv_timeout(Duration::from_millis(500))
        .is_ok();
    release_first.send(()).unwrap();
    first.join().unwrap().unwrap();
    second.join().unwrap().unwrap();
    let reloaded = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        !entered_before_first_commit,
        "a second independent handle entered before the first durable commit"
    );
    assert_eq!(
        reloaded.items.len(),
        2,
        "both frozen Events survive reopening"
    );
}

#[test]
fn same_principal_on_different_servers_has_distinct_outbound_scope() {
    let first =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerA");
    let second =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerB");
    assert_ne!(
        outbound_storage_scope(&first, OutboundLane::Standard).unwrap(),
        outbound_storage_scope(&second, OutboundLane::Standard).unwrap()
    );
}

const FIXTURE_REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

/// One valid queued submission. Kept deliberately ordinary: these tests are
/// about the storage adapter, so the submission only has to be something
/// `SendQueue::enqueue` accepts and `from_snapshot` reads back.
fn fixture_submission(nth: usize) -> garth::QueuedSubmission {
    let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
    ));
    let payload = arkret_sdk::MessageCreatePayload::with_content(
        arkret_sdk::StrandId::new("ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df")
            .unwrap(),
        "discussion",
        arkret_sdk::ContentBlock::text(format!("queued fixture {nth}")),
    );
    let mut event = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MessageCreate>::new(
        arkret_sdk::ScopeRef::Realm {
            realm_id: fixture::realm_id(FIXTURE_REALM),
        },
        actor_id,
        payload,
    )
    .unwrap()
    .author_with_digest_suite(
        arkret_canonical::Timestamp::from_millisecond(
            1_760_000_000_000 + i64::try_from(nth).unwrap_or(0),
        )
        .ok()
        .unwrap(),
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap();
    event
        .sign_ed25519(
            "did:web:alice.example",
            "did:web:alice.example#key-1",
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .expect("fixture Event has a real producer proof");
    let event = event.into_event();
    garth::QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission {
            agent_runtime_key_claim: None,
            recovery_policy_approval: None,
            mls_group_state_material: None,
            mls_join_admission_receipt: None,
            request_attestation: None,
            event,
            approval_signatures: None,
        },
    ))
    .expect("fixture submission is structurally valid")
}

#[tokio::test]
async fn mls_retry_unit_and_pending_provider_survive_the_same_atomic_vault_cut() {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: fixture::realm_id(FIXTURE_REALM),
    };
    let actor = fixture::account_actor("did:web:alice.example");
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    let identity =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device).unwrap();
    let genesis =
        arkret_sdk::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0).unwrap();
    let mut group = identity
        .create_group_with_governance_binding(&scope, &genesis)
        .unwrap();
    let base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [1; 32]);
    let binding =
        arkret_sdk::MlsGovernanceBindingPayload::new(scope.clone(), Some(base.clone()), 0, 1, 1)
            .unwrap();
    let commit = group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let public_material = group
        .pending_public_group_state_bytes(&commit, &binding)
        .unwrap();
    let payload = {
        let (info, tree) =
            crate::test_support::content::public_refs(&public_material.0, &public_material.1);
        arkret_sdk::MlsCommitPayload::new(base.clone(), 1, &commit, binding, info, tree)
    }
    .unwrap();
    let mut authored = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MlsCommit>::new(
        scope, actor, payload,
    )
    .unwrap()
    .author_with_digest_suite(crate::clock::now_utc(), arkret_sdk::DigestSuite::Sha256)
    .unwrap();
    authored
        .sign_ed25519(
            "did:web:alice.example",
            "did:web:alice.example#key-1",
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap();
    let submission = garth::QueuedSubmission::new(
        arkret_wire::AuthoritySubmitRequestBody::MlsCommit(arkret_wire::MlsCommitSubmission {
            mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
                &public_material.0,
                &public_material.1,
            )),
            commit_event: authored.into_event(),
            approval_signatures: None,
            recovery_source: None,
            welcomes: Vec::new(),
            idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
                crate::clock::now_unix_ms(),
            ))
            .unwrap(),
        }),
    )
    .unwrap();
    let private = serde_json::to_vec(&group.export_state_record().unwrap()).unwrap();
    let mut checkpoint = garth::mls::checkpoint::encrypt_state(
        FIXTURE_REALM,
        group.group_id().as_str(),
        0,
        &private,
        "test secret",
        &[1; 16],
    );
    checkpoint.group_state_event_id = Some(base);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("mls.json");
    let vault = InksonOutboundStore::for_test_path(path.clone());
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        vault
            .freeze_mls_commit(submission.clone(), checkpoint.clone())
            .await
            .is_err()
    );
    assert!(!path.exists(), "a failed cut must publish neither half");
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    vault
        .freeze_mls_commit(submission.clone(), checkpoint.clone())
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    let held = reopened
        .mls_commit_checkpoint(&submission.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held, checkpoint);
    let queue = reopened
        .mutate_outbound(|queue| Ok(queue.snapshot()))
        .await
        .unwrap();
    assert_eq!(queue.items[0].request(), &submission.request);
    let restored = crate::mls::persistence::restore_envelope(&held, "test secret", 0).unwrap();
    assert!(restored.has_pending_commit());
    assert_eq!(restored.epoch(), 0);
    let mut changed = checkpoint;
    changed.ciphertext_hex.push('0');
    assert!(
        reopened
            .freeze_mls_commit(submission.clone(), changed)
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "substitution must be zero write"
    );
    assert!(
        reopened
            .begin_mls_rejection_cleanup(submission.primary_event())
            .await
            .is_err()
    );
    reopened
        .mutate_state(|state| {
            let item = state
                .items
                .iter_mut()
                .find(|item| item.event_id() == &submission.event_id)
                .unwrap();
            item.submission
                .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    reason_code: "failed_precondition".into(),
                })?;
            item.status = garth::SendQueueStatus::Rejected;
            item.settled_at = Some(crate::clock::now_utc());
            Ok(())
        })
        .await
        .unwrap();
    let refused = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        reopened
            .begin_mls_rejection_cleanup(submission.primary_event())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), refused);
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    reopened
        .begin_mls_rejection_cleanup(submission.primary_event())
        .await
        .unwrap();
    let again = InksonOutboundStore::for_test_path(path.clone());
    again
        .mutate_state(|state| {
            assert!(
                state
                    .mls_rejection_cleanup_intents
                    .contains_key(&submission.event_id)
            );
            assert!(
                state
                    .mls_commit_checkpoints
                    .contains_key(&submission.event_id)
            );
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        again
            .mutate_outbound(|queue| Ok(queue.compact_terminal_before(
                crate::clock::now_utc() + jiff::SignedDuration::from_hours((1) * 24)
            )))
            .await
            .is_err()
    );
    again
        .retire_mls_commit_checkpoint(&submission.event_id)
        .await
        .unwrap();
    let retired = InksonOutboundStore::for_test_path(path);
    assert!(
        retired
            .mls_commit_checkpoint(&submission.event_id)
            .await
            .unwrap()
            .is_none()
    );
    retired
        .mutate_state(|state| {
            assert!(
                !state
                    .mls_rejection_cleanup_intents
                    .contains_key(&submission.event_id)
            );
            Ok(())
        })
        .await
        .unwrap();
}

fn enqueue_items(queue: &mut garth::SendQueue, count: usize) {
    let now = arkret_canonical::Timestamp::now();
    for index in 0..count {
        queue.enqueue(fixture_submission(index), now).unwrap();
    }
}

/// A store whose durable write always fails, to prove the adapter reports
/// the failure instead of returning `Ok` on a queue that was never stored.
#[derive(Debug)]
struct RefusingStore;

impl garth::SecureKeyStore for RefusingStore {
    fn store_secret_bytes(
        &self,
        _key: &str,
        _value: &[u8],
    ) -> Result<(), garth::SecureKeyStoreError> {
        Err(garth::SecureKeyStoreError::Backend(
            "entries store unavailable".to_owned(),
        ))
    }

    fn get_secret_bytes(
        &self,
        _key: &str,
    ) -> Result<Option<arkret_sdk::KeyBytes>, garth::SecureKeyStoreError> {
        Ok(None)
    }

    fn read_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
    ) -> StoreFuture<'a, Result<Option<arkret_sdk::KeyBytes>, garth::SecureKeyStoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
        _expected: Option<&'a [u8]>,
        _replacement: &'a [u8],
    ) -> StoreFuture<'a, Result<bool, garth::SecureKeyStoreError>> {
        Box::pin(async {
            Err(garth::SecureKeyStoreError::Backend(
                "entries store unavailable".into(),
            ))
        })
    }

    fn delete_secret(&self, _key: &str) -> Result<(), garth::SecureKeyStoreError> {
        Ok(())
    }

    fn list_secret_keys(
        &self,
        _prefix: Option<&str>,
    ) -> Result<Vec<String>, garth::SecureKeyStoreError> {
        Ok(Vec::new())
    }

    fn backend_info(&self) -> garth::SecureKeyStoreBackendInfo {
        garth::SecureKeyStoreBackendInfo {
            name: "refusing_test_store",
            hardware_backed: false,
            exportable: false,
        }
    }
}

#[tokio::test]
async fn a_queue_round_trips_through_the_secure_store() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";

    let enqueued = mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 3);
        Ok(queue.items().len())
    })
    .await
    .unwrap();
    assert_eq!(enqueued, 3);

    let reloaded = mutate_queue_in_store(&store, key, |queue| Ok(queue.items().len()))
        .await
        .unwrap();
    assert_eq!(reloaded, 3, "a persisted queue must reload with every item");
}

#[tokio::test]
async fn unknown_outbound_fields_do_not_rewrite_the_vault() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";
    let mut queue = garth::SendQueue::default();
    enqueue_items(&mut queue, 1);
    let mut raw = serde_json::to_value(queue.snapshot()).unwrap();
    raw["unexpected"] = serde_json::json!(true);
    let original = raw.to_string();
    store.store_secret(key, &original).unwrap();
    assert!(
        mutate_queue_in_store(&store, key, |_| Ok(()))
            .await
            .is_err()
    );
    assert_eq!(store.get_secret(key).unwrap().unwrap(), original);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("standard.json");
    std::fs::write(&path, &original).unwrap();
    assert!(mutate_queue_in_file(&path, |_| Ok(())).await.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[tokio::test]
async fn current_queue_damage_does_not_rewrite_the_vault() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";
    let mut queue = garth::SendQueue::default();
    enqueue_items(&mut queue, 1);
    let mut raw = serde_json::to_value(queue.snapshot()).unwrap();
    raw["items"][0]["status"] = serde_json::json!("sent");
    let original = raw.to_string();
    store.store_secret(key, &original).unwrap();
    assert!(
        mutate_queue_in_store(&store, key, |_| Ok(()))
            .await
            .is_err()
    );
    assert_eq!(store.get_secret(key).unwrap().unwrap(), original);
}

#[tokio::test]
async fn damaged_pages_cannot_be_overwritten() {
    let store = garth::MemorySecureKeyStore::new();
    let key = "inkson.outbound.v1::page-test.standard";
    let old = mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 24);
        Ok(queue.snapshot())
    })
    .await
    .unwrap();
    mutate_queue_in_store(&store, key, |queue| {
        queue.enqueue(fixture_submission(24), crate::clock::now_utc())?;
        Ok(())
    })
    .await
    .unwrap();
    let root = store.get_secret_bytes(key).unwrap().unwrap();
    let page = format!("{key}.page.0");
    let archived = store.get_secret_bytes(&page).unwrap().unwrap();
    clear_validated_queues();
    let (_, loaded, _) = read_validated_queue(&store, key, None).await.unwrap();
    assert_eq!(loaded.items[..24], old.items[..]);
    store.store_secret_bytes(&page, b"damaged").unwrap();
    assert!(
        mutate_state_in_store(&store, key, |state| {
            state.items[0].attempts += 1;
            Ok(())
        })
        .await
        .is_err()
    );
    assert_eq!(
        store.get_secret_bytes(key).unwrap().unwrap().as_slice(),
        root.as_slice()
    );
    clear_validated_queues();
    assert!(read_validated_queue(&store, key, None).await.is_err());
    store
        .store_secret_bytes(&page, archived.as_slice())
        .unwrap();
    assert_eq!(
        read_validated_queue(&store, key, None)
            .await
            .unwrap()
            .1
            .items
            .len(),
        25
    );
}

#[tokio::test]
async fn a_queue_past_the_localstorage_quota_round_trips_intact() {
    // The move off localStorage exists for exactly this shape. Encoding and
    // reloading is verified here; that the browser tier actually accepts
    // this many bytes is the browser contract in
    // `tests/wasm_indexed_db_capacity.rs`.
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";

    mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 5120);
        Ok(())
    })
    .await
    .unwrap();

    let encoded_len: usize = store
        .list_secret_keys(Some(key))
        .unwrap()
        .iter()
        .map(|name| {
            store
                .get_secret_bytes(name)
                .unwrap()
                .unwrap()
                .as_slice()
                .len()
        })
        .sum();
    clear_validated_queues();
    assert!(
        encoded_len > 5 * 1024 * 1024,
        "fixture queue is only {encoded_len} bytes; it no longer exceeds the \
         localStorage quota this test exists to clear"
    );

    let (items, first, last) = mutate_queue_in_store(&store, key, |queue| {
        let items = queue.items();
        Ok((
            items.len(),
            items.first().unwrap().event_id().clone(),
            items.last().unwrap().event_id().clone(),
        ))
    })
    .await
    .unwrap();
    assert_eq!(items, 5120);
    assert_ne!(
        first, last,
        "every queued item keeps its own Event identity"
    );
}

#[tokio::test]
async fn a_refused_durable_write_is_reported_not_swallowed() {
    // Fail closed: the caller must learn its Event was not persisted, or it
    // will treat an unqueued write as queued.
    let error = mutate_queue_in_store(
        &RefusingStore,
        "inkson.outbound.v1::nsA.standard",
        |queue| {
            enqueue_items(queue, 1);
            Ok(())
        },
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("persist outbound queue"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn an_empty_snapshot_is_a_true_read_and_does_not_write() {
    let item_count = mutate_queue_in_store(
        &RefusingStore,
        "inkson.outbound.v1::nsA.standard",
        |queue| Ok(queue.items().len()),
    )
    .await
    .expect("an unchanged empty queue must not attempt durable persistence");
    assert_eq!(item_count, 0);
}

#[tokio::test]
async fn a_native_queue_file_is_replaced_atomically_and_reloads() {
    let directory = std::env::temp_dir().join(format!(
        "inkson-outbound-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let path = directory.join("standard.json");

    mutate_queue_in_file(&path, |queue| {
        enqueue_items(queue, 4);
        Ok(())
    })
    .await
    .unwrap();
    assert!(
        !path.with_extension("json.tmp").exists(),
        "the staged file must be renamed, not left behind"
    );

    let reloaded = mutate_queue_in_file(&path, |queue| Ok(queue.items().len()))
        .await
        .unwrap();
    assert_eq!(reloaded, 4);
    std::fs::remove_dir_all(&directory).ok();
}

#[test]
fn mls_and_standard_lanes_are_distinct_within_one_authority() {
    let authority =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerA");
    assert_ne!(
        outbound_storage_scope(&authority, OutboundLane::Standard).unwrap(),
        outbound_storage_scope(&authority, OutboundLane::MlsCommit).unwrap()
    );
}

#[test]
fn agent_provision_replays_only_when_acceptance_is_ambiguous() {
    let evidence = std::collections::BTreeMap::from([(
        "idempotency_key".to_owned(),
        serde_json::json!("0196419b-0000-7000-8000-000000000123"),
    )]);
    let classify = |error| {
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::SelfAgentCommandProvisionV1,
            "session_grant",
            error,
            &evidence,
            0,
        )
    };
    let denial = arkret_wire::Problem::from_code("capability_denied", "Capability denied");
    assert!(matches!(
        classify(Some((403, &denial))),
        OutboundOperationFailureClass::TerminalStop { .. }
    ));
    assert_eq!(
        classify(None),
        OutboundOperationFailureClass::RetainAndReplayExactIntent
    );
}

#[tokio::test]
async fn recovery_select_classifier_and_durable_queues_cover_timeout_rejection_and_restart_budget()
{
    // 1. Unified classifier: transport timeout retains exact intent, mismatched status or 4xx
    //    stops,
    // and 1-retry budget (`prior_automatic_retries = 1`) never loops.
    let empty_req = std::collections::BTreeMap::new();
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
            "session_grant",
            None,
            &empty_req,
            0,
        ),
        OutboundOperationFailureClass::RetainAndReplayExactIntent
    );

    let push_req = std::collections::BTreeMap::from([
        (
            "request_id".to_owned(),
            serde_json::json!("ak:request:01964137-0000-7000-8000-000000000001"),
        ),
        (
            "event".to_owned(),
            serde_json::json!({"kind": "ak.device.push_route"}),
        ),
    ]);
    let cas_problem = arkret_wire::Problem::from_code("cas_conflict", "stale revision")
        .with_extension("current_revision", serde_json::json!("4"));
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((409, &cas_problem)),
            &push_req,
            0,
        ),
        OutboundOperationFailureClass::AutomaticOnce("recheck_registration_target_and_resign")
    );
    // Exhausted 1-retry budget (`prior_automatic_retries = 1`) -> TerminalStop (no infinite loop).
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((409, &cas_problem)),
            &push_req,
            1,
        ),
        OutboundOperationFailureClass::TerminalStop {
            manual_action: None,
        }
    );
    // Mismatched HTTP status vs Problem.status -> TerminalStop immediately.
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((503, &cas_problem)),
            &push_req,
            0,
        ),
        OutboundOperationFailureClass::TerminalStop {
            manual_action: None,
        }
    );

    // 2. Durable Agent provision queue across restart:
    //    - Timeout retains exact pre-signed bytes & idempotency_key + incremented attempts across
    //      reload.
    //    - Explicit terminal rejection transitions record to settled terminal_failure and stops
    //      retries.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("agent-provision-0806.json");
    let controller = arkret_sdk::Did::new("did:web:controller.0806.example").unwrap();
    let authority = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&controller).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.0806.example").unwrap(),
    );
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000019").unwrap();
    let secrets = std::sync::Arc::new(garth::MemorySecureKeyStore::new());
    crate::secure_key_store::UserLocalStore::new(authority.clone(), device_id.clone())
        .unwrap()
        .save_signing_seed(secrets.as_ref(), &[91; 32])
        .unwrap();
    let open_store = || InksonOutboundStore {
        lane: OutboundLane::Standard,
        creator_decision: Default::default(),
        path: path.clone(),
        protection: Some((authority.clone(), secrets.clone())),
    };

    let nonce = crate::operation::uuid_v7();
    let endpoint = "https://station.0806.example";
    let (inception, keys) = crate::agent_identity::prepare_inception(
        endpoint,
        &format!("agent-{nonce}"),
        &authority.principal_id,
    )
    .unwrap();
    let ceremony = crate::agent_identity::provision::ProvisionCeremony {
        authority: authority.clone(),
        device_id,
        controller_did: controller,
        principal_endpoint: endpoint.to_owned(),
        operation_id: arkret_sdk::LocalOperationId::new(nonce.clone()).unwrap(),
        idempotency_key: arkret_sdk::IdempotencyKey::new(nonce).unwrap(),
        slug: "agent-0806".to_owned(),
        avatar_blob_ref: None,
        requested_scope: serde_json::from_value(serde_json::json!({
            "actions": ["ak.self.agent.resource.get.v1"],
            "resources": [{"kind": "operation", "operation": "ak.self.agent.resource.get.v1"}]
        }))
        .unwrap(),
        inception,
        keys,
        authored: None,
        outcome: None,
        profile_event: None,
        profile_commit: None,
        attempts: 0,
        terminal_failure: None,
    };

    let frozen = open_store().freeze_agent_provision(ceremony).await.unwrap();
    let original_idempotency = frozen.idempotency_key.clone();

    // Simulate Attempt 1 -> transport timeout: attempts=1 persisted, reload after restart preserves
    // exact intent & budget.
    let mut after_timeout = frozen.clone();
    after_timeout.attempts = 1;
    open_store()
        .advance_agent_provision(&frozen, after_timeout)
        .await
        .unwrap();
    clear_validated_queues();

    let reloaded = open_store()
        .pending_agent_provisions(&authority)
        .await
        .unwrap();
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].attempts, 1);
    assert_eq!(reloaded[0].idempotency_key, original_idempotency);
    // Attempting to reset attempts backwards across restart is rejected by check_successor.
    let mut reset_budget = reloaded[0].clone();
    reset_budget.attempts = 0;
    assert!(
        open_store()
            .advance_agent_provision(&reloaded[0], reset_budget)
            .await
            .is_err()
    );

    // Simulate Attempt 2 -> explicit terminal protocol rejection (409 duplicate_conflict): stops &
    // leaves pending queue.
    let mut rejected = reloaded[0].clone();
    rejected.attempts = 2;
    rejected.terminal_failure = Some(crate::agent_identity::provision::ProvisionTerminalFailure {
        http_status: 409,
        problem: arkret_wire::Problem::from_code("duplicate_conflict", "conflicting agent intent"),
        manual_action: None,
    });
    open_store()
        .advance_agent_provision(&reloaded[0], rejected)
        .await
        .unwrap();
    clear_validated_queues();

    let after_rejection = open_store()
        .pending_agent_provisions(&authority)
        .await
        .unwrap();
    assert!(
        after_rejection.is_empty(),
        "explicit terminal rejection must remove ceremony from automatic retry loop across restart"
    );
}
