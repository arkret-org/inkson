use super::recovery::own_recovery_tail;
use super::rotation_fixture::{RecoverySource, authority};
use super::*;

const REALM: &str = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";

fn realm_id() -> arkret_sdk::RealmId {
    arkret_sdk::RealmId::new(REALM.to_owned()).unwrap()
}

fn device_id() -> arkret_sdk::DeviceId {
    arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001".to_owned()).unwrap()
}

fn welcome_delivery(recipient: arkret_wire::EndpointId) -> arkret_wire::MlsWelcomeDelivery {
    arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new(
            "ak:mls_welcome_delivery:01904100-0000-7000-8000-000000000009".to_owned(),
        )
        .unwrap(),

        effective_scope: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id(),
        },
        commit_event_ref: arkret_sdk::EventId::new(
            "ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk",
        )
        .unwrap(),
        recipient_actor_id: arkret_sdk::ActorId::account(authority()),
        recipient_endpoint: recipient,
        keypackage_claim_ref: arkret_wire::KeypackageClaimId::new(
            "ak:keypackage_claim:01904100-0000-7000-8000-00000000000a".to_owned(),
        )
        .unwrap(),
        ciphertext_base64url: arkret_sdk::Base64UrlString::new("AQID").unwrap(),
        producer_proof: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_sdk::DidUrl::new("did:web:alice.example#key-1").unwrap(),
            created_at: arkret_canonical::Timestamp::now(),
            signature: arkret_sdk::Base64UrlString::new("A".repeat(86)).unwrap(),
        },
    }
}

#[test]
fn a_welcome_for_another_device_never_resolves_to_this_endpoint() {
    let other =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002".to_owned())
            .unwrap();
    let delivery = welcome_delivery(arkret_wire::EndpointId::Device { device_id: other });
    assert!(welcome_endpoint_identity(&delivery, &authority(), &device_id()).is_err());
}

#[test]
fn an_agent_runtime_welcome_is_not_installable_by_a_human_device() {
    let delivery = welcome_delivery(arkret_wire::EndpointId::AgentRuntime {
        verification_method: arkret_sdk::DidUrl::new("did:web:agent.example#key-1").unwrap(),
    });
    assert!(welcome_endpoint_identity(&delivery, &authority(), &device_id()).is_err());
}

#[test]
fn a_welcome_with_the_right_principal_but_wrong_station_is_rejected() {
    let mut delivery = welcome_delivery(arkret_wire::EndpointId::Device {
        device_id: device_id(),
    });
    delivery.recipient_actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        authority().principal_id,
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example".to_owned()).unwrap(),
    ));
    assert!(welcome_endpoint_identity(&delivery, &authority(), &device_id()).is_err());
}

#[test]
fn this_devices_own_welcome_resolves_to_its_human_device_endpoint() {
    let delivery = welcome_delivery(arkret_wire::EndpointId::Device {
        device_id: device_id(),
    });
    assert_eq!(
        welcome_endpoint_identity(&delivery, &authority(), &device_id()).unwrap(),
        arkret_sdk::MlsEndpointIdentity::human_device(
            authority().principal_id.clone(),
            device_id()
        )
    );
}

fn consume_command() -> arkret_sdk::RecipientMlsDurableReceipt {
    let method = arkret_sdk::DidUrl::new("did:web:alice.example#device").unwrap();
    let signature = || arkret_sdk::KeyOperationSignature {
        kid: arkret_sdk::NonEmptyString::new(method.as_str().to_owned()).unwrap(),
        signature_algorithm: Some(arkret_sdk::NonEmptyString::new("Ed25519").unwrap()),
        signature: arkret_sdk::Base64UrlString::new("A".repeat(86)).unwrap(),
    };
    let delivery = welcome_delivery(arkret_wire::EndpointId::Device {
        device_id: device_id(),
    });
    arkret_sdk::RecipientMlsDurableReceipt {
        claim_id: delivery.keypackage_claim_ref.clone(),
        domain: arkret_sdk::NonEmptyString::new(
            arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
        )
        .unwrap(),
        claim_request_id: arkret_sdk::Base64UrlString::new("Y2xhaW0tcmVxdWVzdC1pZC0x").unwrap(),
        keypackage_ref: arkret_sdk::NonEmptyString::new(format!("sha256:{}", "33".repeat(32)))
            .unwrap(),
        recipient: arkret_sdk::RecipientMlsDurableSigner::Device {
            recipient_account_id: authority(),
            recipient_device_id: device_id(),
            device_verification_method: method.clone(),
        },
        recipient_id: authority().station_id,
        effective_scope: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id(),
        },
        mls_epoch: 1,
        welcome_ref: delivery.welcome_id.clone(),
        welcome_digest: delivery.durable_receipt_digest().unwrap(),
        durable_at: arkret_canonical::Timestamp::from_parts(1_790_000_000, 0).unwrap(),
        signature: signature(),
    }
}

fn checkpoint() -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
    garth::mls::checkpoint::encrypt_state(REALM, "AQID", 1, b"one", "test-secret", &[7; 16])
}

fn accepted_event() -> arkret_sdk::EventId {
    arkret_sdk::EventId::new("ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk").unwrap()
}

fn handle(
    store: crate::state::LocalStateStore,
) -> (
    StateStoreHandle,
    std::sync::Arc<std::sync::Mutex<crate::state::LocalStateStore>>,
) {
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let read = shared.clone();
    let write = shared.clone();
    (
        StateStoreHandle::new(
            move |callback| callback(&read.lock().unwrap()),
            move |callback| callback(&mut write.lock().unwrap()),
        ),
        shared,
    )
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "inkson-welcome-consume-{name}-{}-{}",
        std::process::id(),
        crate::operation::uuid_v7(),
    ))
}

fn owed_bytes(store: &crate::state::LocalStateStore) -> Vec<String> {
    store
        .pending_keypackage_consumes()
        .unwrap()
        .into_iter()
        .map(|(_, request)| arkret_sdk::canonical::canonical_json_string(&request).unwrap())
        .collect()
}

#[tokio::test]
async fn cancelled_checkpoint_adapter_retains_the_exact_durable_consume_for_restart() {
    let command = consume_command();
    let signed = arkret_sdk::canonical::canonical_json_string(&command).unwrap();
    use garth::mls::checkpoint_port::{MlsCheckpointInstall, MlsCheckpointPort};
    let path = temp_path("cancelled-adapter").with_extension("json");
    let (state, shared) = handle(crate::state::LocalStateStore::with_path(&path));
    let stage = crate::mls::checkpoint_port::CheckpointPort {
        single_use_welcome: false,
        roster_history: None,
        state: &state,
        guard: |_: &crate::state::LocalStateStore| Ok(()),
    }
    .stage(MlsCheckpointInstall {
        scope: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id(),
        },
        checkpoint: checkpoint(),
        accepted_event_id: accepted_event(),
        consume: Some(command),
    })
    .unwrap();
    drop(stage);
    assert_eq!(owed_bytes(&shared.lock().unwrap()), vec![signed]);
    assert_eq!(
        owed_bytes(&crate::state::LocalStateStore::with_path(&path)),
        owed_bytes(&shared.lock().unwrap())
    );
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn signed_roster_task_and_welcome_checkpoint_reopen_and_freeze_atomically() {
    use garth::mls::checkpoint_port::{
        MlsCheckpointInstall, MlsCheckpointPort, MlsCheckpointStage,
    };

    use crate::mls::roster_history::{RosterHistoryPhase, RosterHistoryTask};
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/mls-roster-client-roles-fixture.json",
    )
    .unwrap();
    let page: arkret_sdk::MlsSelfRosterAuthorityReadResponseBody = serde_json::from_value(
        fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "signed_installation_genesis")
            .unwrap()["instance"]
            .clone(),
    )
    .unwrap();
    let manifest = &page.roster.manifest;
    let account = manifest.caller_actor_id.as_account_id().unwrap().clone();
    let scope = manifest.effective_scope.clone();
    let target = manifest.target_commit_event_ref.clone();
    let selector = arkret_sdk::MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: Some(
            page.roster
                .installation
                .as_ref()
                .unwrap()
                .manifest
                .installation_nonce
                .clone(),
        ),
        full_manifest_digest: None,
        effective_scope: scope.clone(),
        target_commit_event_ref: target.clone(),
        target_epoch: manifest.target_epoch,
        caller_actor_id: manifest.caller_actor_id.clone(),
        cursor: None,
    };
    arkret_sdk::VerifiedMlsMemberRoster::verify(std::slice::from_ref(&page), &selector).unwrap();
    let profile = crate::test_support::AccountFixture::new("did:web:bob.example")
        .station(account.station_id.as_str())
        .build();
    assert_eq!(profile.authority, account);
    // The signature KAT has a synthetic Genesis reference. This test
    // exercises the production account-store transaction and exact signed
    // evidence, independently of the native RFC Welcome tests.
    let task = RosterHistoryTask {
        account: account.clone(),
        device: profile.device_id.clone(),
        installation: selector,
        excerpt: std::sync::Arc::new(vec![page]),
        full_prefix: Default::default(),
        ancestry: Default::default(),
        installation_verification: Default::default(),
        claims: Default::default(),
        conflicting_claim: None,
        phase: RosterHistoryPhase::Pending,
        revision: 0,
        paused_reason: None,
    };
    let path = temp_path("roster-checkpoint-atomic").with_extension("json");
    let mut store = crate::state::LocalStateStore::with_path(&path);
    store.switch_active_account(&profile).unwrap();
    let (state, shared) = handle(store);
    let checkpoint = garth::mls::checkpoint::encrypt_state(
        &scope.effective_scope_key().unwrap(),
        scope.canonical_mls_group_id().unwrap().as_str(),
        0,
        b"sealed test state",
        "test-secret",
        &[9; 16],
    );
    let mut consume = consume_command();
    consume.effective_scope = scope.clone();
    consume.mls_epoch = 0;
    consume.recipient_id = account.station_id.clone();
    consume.recipient = arkret_sdk::RecipientMlsDurableSigner::Device {
        recipient_account_id: account,
        recipient_device_id: profile.device_id.clone(),
        device_verification_method: arkret_sdk::DidUrl::new("did:web:bob.example#device").unwrap(),
    };
    let mut stage = crate::mls::checkpoint_port::CheckpointPort {
        state: &state,
        guard: |_: &crate::state::LocalStateStore| Ok(()),
        single_use_welcome: false,
        roster_history: Some(task),
    }
    .stage(MlsCheckpointInstall {
        scope: scope.clone(),
        checkpoint,
        accepted_event_id: target.clone(),
        consume: Some(consume),
    })
    .unwrap();
    stage.make_durable().await.unwrap();
    stage.publish().unwrap();
    drop(shared);
    let mut reopened = crate::state::LocalStateStore::with_path(&path);
    reopened.switch_active_account(&profile).unwrap();
    assert!(reopened.mls_checkpoint_for_scope(&scope).is_some());
    assert_eq!(reopened.roster_history_tasks().len(), 1);
    let mut task = reopened.roster_history_tasks().pop().unwrap();
    assert_eq!(task.installation.target_commit_event_ref, target);
    task.phase = RosterHistoryPhase::Frozen("verified original conflict".into());
    reopened
        .persist_roster_history_progress(task)
        .unwrap()
        .unwrap()
        .wait()
        .await
        .unwrap();
    drop(reopened);
    let mut reopened = crate::state::LocalStateStore::with_path(&path);
    reopened.switch_active_account(&profile).unwrap();
    assert!(reopened.roster_history_frozen(&scope, None));
    assert!(reopened.mls_checkpoint_for_scope(&scope).is_none());
    reopened.clear_account_scoped();
    assert!(reopened.roster_history_frozen(&scope, None));
    let (state, _) = handle(reopened);
    assert!(
        crate::mls::read_durable_checkpoint(&state, &scope)
            .await
            .is_err()
    );
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn checkpoint_adapter_rejects_late_completion_after_generation_replacement() {
    use garth::mls::checkpoint_port::{
        MlsCheckpointInstall, MlsCheckpointPort, MlsCheckpointStage,
    };
    let path = temp_path("replaced-adapter").with_extension("json");
    let (state, _) = handle(crate::state::LocalStateStore::with_path(&path));
    let mut stage = crate::mls::checkpoint_port::CheckpointPort {
        single_use_welcome: false,
        roster_history: None,
        state: &state,
        guard: |_: &crate::state::LocalStateStore| Ok(()),
    }
    .stage(MlsCheckpointInstall {
        scope: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id(),
        },
        checkpoint: checkpoint(),
        accepted_event_id: accepted_event(),
        consume: None,
    })
    .unwrap();
    stage.make_durable().await.unwrap();
    state.write(|store| store.set_current_generation(store.current_generation() + 1));
    assert!(
        stage
            .publish()
            .unwrap_err()
            .to_string()
            .contains("replaced session")
    );
    let _ = std::fs::remove_file(path);
}

/// decision 0121: a joined Welcome whose checkpoint flush does not
/// resolve owes no consume, so nothing is ever sent for it.
#[tokio::test]
async fn a_join_that_is_not_durable_owes_no_consume() {
    let command = consume_command();
    let signed = arkret_sdk::canonical::canonical_json_string(&command).unwrap();
    let blocker = temp_path("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let (state, shared) = handle(crate::state::LocalStateStore::with_path(
        blocker.join("state.json"),
    ));
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id(),
    };
    assert!(
        record_joined_welcome(&state, &scope, checkpoint(), &accepted_event(), &command)
            .await
            .is_err()
    );
    assert!(
        shared
            .lock()
            .unwrap()
            .pending_keypackage_consumes()
            .map(|commands| commands.is_empty())
            .unwrap_or(true)
    );
    std::fs::remove_file(&blocker).unwrap();
    std::fs::create_dir(&blocker).unwrap();
    state
        .read(|store| store.begin_durable_flush())
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(owed_bytes(&shared.lock().unwrap()), vec![signed]);
    let _ = std::fs::remove_file(blocker.join("state.json"));
    let _ = std::fs::remove_dir(blocker);
}

/// A durable join owes its consume across a restart; a lost response
/// resends the exact same signed bytes, and a settled consume is
/// forgotten durably.
#[tokio::test]
async fn a_lost_consume_response_resends_the_durable_command_unchanged() {
    let path = temp_path("durable").with_extension("json");
    let (state, _) = handle(crate::state::LocalStateStore::with_path(&path));
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id(),
    };
    let command = consume_command();
    record_joined_welcome(&state, &scope, checkpoint(), &accepted_event(), &command)
        .await
        .unwrap();
    let signed = arkret_sdk::canonical::canonical_json_string(&command).unwrap();
    let restarted = crate::state::LocalStateStore::with_path(&path);
    assert_eq!(owed_bytes(&restarted), vec![signed.clone()]);

    let sent = std::cell::RefCell::new(Vec::new());
    let lost = crate::mls::welcome_consume::drain_owed_consumes(
        restarted.pending_keypackage_consumes().unwrap(),
        |(_, request)| {
            sent.borrow_mut()
                .push(arkret_sdk::canonical::canonical_json_string(&request).unwrap());
            async { crate::mls::welcome_consume::ConsumeAttempt::Retry("lost".to_owned()) }
        },
    )
    .await;
    assert!(lost.iter().all(|(_, attempt)| !attempt.settled()));
    let (state, shared) = handle(restarted);
    let pending_consumes = shared
        .lock()
        .unwrap()
        .pending_keypackage_consumes()
        .unwrap();
    let consumed =
        crate::mls::welcome_consume::drain_owed_consumes(pending_consumes, |(_, request)| {
            sent.borrow_mut()
                .push(arkret_sdk::canonical::canonical_json_string(&request).unwrap());
            async { crate::mls::welcome_consume::ConsumeAttempt::Consumed }
        })
        .await;
    assert_eq!(sent.into_inner(), vec![signed.clone(), signed]);
    for ((claim_id, _), attempt) in consumed {
        assert!(attempt.settled());
        state
            .write(|store| store.forget_pending_keypackage_consume(&claim_id))
            .unwrap()
            .wait()
            .await
            .unwrap();
    }
    assert!(owed_bytes(&crate::state::LocalStateStore::with_path(&path)).is_empty());
    let _ = std::fs::remove_file(path);
}

#[test]
fn installed_state_must_match_the_exact_accepted_group_and_epoch() {
    let accepted_group = arkret_wire::MlsGroupId::new("A".repeat(43)).unwrap();
    let another_group = arkret_wire::MlsGroupId::new("B".repeat(43)).unwrap();

    assert!(validate_installed_coordinate(&accepted_group, 7, &accepted_group, 7).is_ok());
    assert_eq!(
        validate_installed_coordinate(&another_group, 7, &accepted_group, 7).unwrap_err(),
        "installed MLS state differs from the accepted transition group or epoch"
    );
    assert_eq!(
        validate_installed_coordinate(&accepted_group, 6, &accepted_group, 7).unwrap_err(),
        "installed MLS state differs from the accepted transition group or epoch"
    );
}

#[test]
fn staged_sidecar_commit_installs_from_immutable_base_after_restart() {
    let account = authority();
    let device = device_id();
    let actor = arkret_sdk::ActorId::account(account.clone());
    let create = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [51; 32]);
    let sidecar = arkret_sdk::RealmId::from_event_id(&create);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let identity =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device.clone())
            .unwrap();
    let mut group = identity.create_group(&scope).unwrap();
    group
        .install_local_creator_binding(actor.clone(), Some(create.clone()))
        .unwrap();
    let base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [52; 32]);
    let binding = arkret_sdk::MlsGovernanceBindingPayload::sidecar(
        sidecar.clone(),
        Some(base.clone()),
        0,
        1,
        0,
        arkret_sdk::sidecar_participant_authority_digest(
            &sidecar,
            &realm_id(),
            &account,
            &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [81; 32]),
            &[],
        )
        .unwrap(),
    )
    .unwrap();
    let before = group.export_state_record().unwrap();
    let envelope = group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let accepted = crate::test_support::accepted_mls_commit_with_binding(
        actor,
        &envelope,
        (binding).clone(),
        53,
        group
            .pending_public_group_state_bytes(&envelope, &binding)
            .unwrap(),
    );
    let pending = serde_json::to_vec(&group.export_state_record().unwrap()).unwrap();
    let restore = || {
        arkret_sdk::ArkretMlsGroup::restore_test_codec_group(
            &serde_json::from_slice(&pending).unwrap(),
        )
        .unwrap()
    };
    let mut restarted = restore();
    let wrong_base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [54; 32]);
    assert!(
        install_staged_outbound_commit(
            &mut restarted,
            &accepted,
            &wrong_base,
            &account,
            &device,
            &[]
        )
        .is_err()
    );
    assert_eq!(restarted.epoch(), 0);
    let mut wrong_account = account.clone();
    wrong_account.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:another.example").unwrap();
    assert!(
        install_staged_outbound_commit(
            &mut restarted,
            &accepted,
            &base,
            &wrong_account,
            &device,
            &[]
        )
        .is_err()
    );
    let wrong_device =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002").unwrap();
    assert!(
        install_staged_outbound_commit(
            &mut restarted,
            &accepted,
            &base,
            &account,
            &wrong_device,
            &[]
        )
        .is_err()
    );
    let mut unstaged = arkret_sdk::ArkretMlsGroup::restore_test_codec_group(&before).unwrap();
    assert!(
        install_staged_outbound_commit(&mut unstaged, &accepted, &base, &account, &device, &[])
            .is_err()
    );
    install_staged_outbound_commit(&mut restarted, &accepted, &base, &account, &device, &[])
        .unwrap();
    assert_eq!(restarted.epoch(), 1);
    assert_eq!(restarted.verified_leaf_bindings().unwrap().len(), 1);
    assert!(
        install_staged_outbound_commit(&mut restarted, &accepted, &base, &account, &device, &[])
            .is_err()
    );
}
// Closed transport fixture only: these bytes are never passed to RFC processing.
pub(crate) fn recovery_realm_id() -> arkret_sdk::RealmId {
    crate::test_support::committed_event::verified_realm_fixture_as(
        realm_id(),
        Vec::new(),
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
        "ak:device:0196419b-0000-7000-8000-000000000001",
    )
    .0
    .realm_id
}

fn recovery_commit_payload(base: arkret_sdk::EventId, previous_epoch: u64) -> serde_json::Value {
    let next_epoch = previous_epoch.checked_add(1).unwrap();
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
        recovery_realm_id(),
        Some(base.clone()),
        previous_epoch,
        next_epoch,
        0,
    )
    .unwrap();
    let bytes = b"accepted-commit-source-fence-fixture";
    let envelope = arkret_sdk::MlsCommitEnvelope {
        group_id: binding.mls_group_id().unwrap(),
        epoch: next_epoch,
        commit: arkret_sdk::base64url_encode(bytes),
        commit_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(bytes)).unwrap(),
        ratchet_tree: None,
    };
    let payload = {
        let public_material = {
            let bytes = arkret_sdk::base64url_decode(&envelope.commit).unwrap();
            (bytes.clone(), bytes)
        };
        let (info, tree) =
            crate::test_support::content::public_refs(&public_material.0, &public_material.1);
        arkret_sdk::MlsCommitPayload::new(base, 0, &envelope, binding, info, tree)
    }
    .unwrap();
    payload.validate().unwrap();
    serde_json::to_value(payload).unwrap()
}

fn recovery_seal_commit(mut commit: arkret_sdk::StreamCommit) -> arkret_sdk::StreamCommit {
    let mut body = serde_json::to_value(&commit).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    commit.commit_id =
        arkret_sdk::StreamCommitId::from_digest(arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(&body).unwrap(),
        ));
    let commit =
        crate::test_support::committed_event::FixtureStation::did_web().seal_commit(commit);
    commit.validate_content_address().unwrap();
    let wire: arkret_sdk::StreamCommit =
        serde_json::from_value(serde_json::to_value(&commit).unwrap()).unwrap();
    assert_eq!(
        wire, commit,
        "canonical millisecond wire roundtrip retains signed original"
    );
    wire.validate_content_address().unwrap();
    wire
}

/// Independently located original PCR authorization transport coordinates.
/// This does not claim actual PG admission or independently download PCR
/// permissions; the real historical query and Event Ed verifier remain active.
fn recovery_original_source(
    event: &arkret_sdk::Event,
    template: &arkret_sdk::StreamCommit,
) -> (arkret_sdk::ResolvedSignerKey, arkret_canonical::Timestamp) {
    let create = arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        arkret_sdk::canonical::sha256_bytes(b"artifact recovery original PCR create"),
    );
    let source_event = arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        arkret_sdk::canonical::sha256_bytes(b"artifact recovery original Device authorization"),
    );
    let mut genesis = template.clone();

    genesis.stream_ref = arkret_sdk::StreamRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&create),
    };
    genesis.event_ref = create.clone();
    genesis.stream_position = 0;
    genesis.previous_commit_ref = None;
    genesis.producer_signer_fact_digest = None;
    genesis.authority_ref = arkret_sdk::StreamCommitAuthorityRef::GenesisOrChangeEvent(create);
    genesis.committed_at = crate::test_support::committed_event::fixture_time(50);
    let genesis = recovery_seal_commit(genesis);
    let mut source = genesis.clone();
    source.event_ref = source_event;
    source.stream_position = 1;
    source.previous_commit_ref = Some(genesis.commit_id);
    let source = recovery_seal_commit(source);
    let signer = arkret_test_kit::keys::seeded_signer(
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .clone(),
        event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
    );
    let key = arkret_sdk::ResolvedSignerKey {
        public_key_base64url: arkret_sdk::Base64UrlString::new(
            arkret_sdk::canonical::base64url_encode(signer.verifying_key().as_bytes()),
        )
        .unwrap(),
        authorization_ref: arkret_sdk::CommittedEventRef {
            event_id: source.event_ref,
            commit_id: source.commit_id.clone(),
            stream_ref: source.stream_ref,
            stream_position: source.stream_position,
        },
        revision: arkret_sdk::CurrentRevision {
            commit_id: source.commit_id,
            stream_position: source.stream_position,
        },
        governance_generation: source.governance_generation,
    };
    assert_ne!(key.authorization_ref.stream_ref, template.stream_ref);
    assert_ne!(key.authorization_ref.event_id, event.event_id);
    assert!(source.committed_at < template.committed_at);
    (key, source.committed_at)
}

fn recovery_signed_rows(entries: Vec<(String, serde_json::Value)>) -> Vec<CommittedEventFullView> {
    let (bundle, _, mut rows) = crate::test_support::committed_event::verified_realm_fixture_as(
        realm_id(),
        entries,
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    let mut previous = recovery_seal_commit(bundle.genesis_commit).commit_id;
    for row in &mut rows {
        row.commit.previous_commit_ref = Some(previous);
        let (key, accepted_at) = recovery_original_source(&row.event, &row.commit);
        let human = row.event.account_device_producer().unwrap().unwrap();
        assert_eq!(human.account_id.station_id, authority().station_id);
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            endpoint_auth_bundle_id: crate::test_support::committed_event::endpoint_anchor()
                .endpoint_auth_bundle
                .endpoint_auth_bundle_id
                .clone(),
            event_id: row.event.event_id.clone(),
            actor: row.event.actual_signer().clone(),
            device_id: human.device_id,
            verification_method: row
                .event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            key,
            accepted_at,
        };
        fact.validate_event_binding(&row.event, arkret_sdk::DigestSuite::Sha256)
            .unwrap();
        row.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
        row.commit = recovery_seal_commit(row.commit.clone());
        fact.validate_commit_binding(row, arkret_sdk::DigestSuite::Sha256)
            .unwrap();
        previous = row.commit.commit_id.clone();
    }
    rows
}

fn recovery_fixture(
    fork: bool,
    withheld: bool,
    floor: u64,
) -> (Vec<serde_json::Value>, Vec<CommittedEventFullView>) {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: recovery_realm_id(),
    };
    let initial_ref = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x32; 32]);
    let first_payload = recovery_commit_payload(initial_ref.clone(), 0);
    let first = recovery_signed_rows(vec![(
        arkret_sdk::EventKind::MlsCommit.as_str().into(),
        first_payload.clone(),
    )])
    .remove(0);
    let mut rows = recovery_signed_rows(vec![
        (
            arkret_sdk::EventKind::MlsCommit.as_str().into(),
            first_payload,
        ),
        (
            arkret_sdk::EventKind::MlsCommit.as_str().into(),
            recovery_commit_payload(first.event.event_id.clone(), 1),
        ),
    ]);
    assert_eq!(rows[0].event.event_id, first.event.event_id);
    if fork {
        rows[1].commit.previous_commit_ref = rows[0].commit.previous_commit_ref.clone();
        rows[1].commit = recovery_seal_commit(rows[1].commit.clone());
    }
    let current = arkret_wire::MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: initial_ref,
        cipher_suite: arkret_sdk::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: rows[1].event.event_id.clone(),
        epoch: 2,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_sdk::BlobRef::new(format!("ak:blob:sha256:{}", "22".repeat(32)))
            .unwrap(),
    };
    recovery_responses(rows, current, fork, withheld, floor)
}

pub(crate) fn call_rotation_base(first: &CommittedEventFullView) -> CommittedEventFullView {
    recovery_signed_rows(vec![(
        first.event.kind.as_str().into(),
        serde_json::json!(first.event.payload),
    )])
    .remove(0)
}

// Use the same authenticated HTTP snapshot, exact base scan and continuous
// stream replay as reconnect. Only the origin is a loopback fixture.
pub(crate) fn call_rotation_sync(
    first: &CommittedEventFullView,
    next: &CommittedEventFullView,
    basis: &arkret_wire::MlsGroupValue,
) -> (
    CommittedEventFullView,
    arkret_wire::MlsGroupValue,
    Vec<serde_json::Value>,
) {
    let rows = recovery_signed_rows(
        [first, next]
            .into_iter()
            .map(|item| {
                (
                    item.event.kind.as_str().into(),
                    serde_json::json!(item.event.payload),
                )
            })
            .collect(),
    );
    assert_eq!(&rows[0], first);
    let mut current = basis.clone();
    current.epoch += 1;
    current.current_mls_commit_event_ref = rows[1].event.event_id.clone();
    current.covered_key_access_revision = current.current_key_access_revision;
    current.public_tree_ref =
        serde_json::from_value(rows[1].event.payload["ratchet_tree_ref"].clone()).unwrap();
    let (bodies, expected) = recovery_responses(rows, current.clone(), false, false, 1);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, _source, server) = recovery_http(bodies, first);
            let (installed, group) = rotation_fixture::sync(client, first, basis).await.unwrap();
            assert_eq!(installed, expected[1]);
            assert_eq!(group, current);
            (installed, group, server.join().unwrap())
        })
}

fn recovery_responses(
    rows: Vec<CommittedEventFullView>,
    current: arkret_wire::MlsGroupValue,
    fork: bool,
    withheld: bool,
    floor: u64,
) -> (Vec<serde_json::Value>, Vec<CommittedEventFullView>) {
    use serde_json::json;
    let scope = current.effective_scope.clone();
    let stream = rows[0].commit.stream_ref.clone();
    let mut snapshot = arkret_wire::RealmStateSnapshot {
        purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
        history_basis: None,
        snapshot_id: arkret_sdk::RealmSnapshotId::from_digest([0; 32]),
        realm_id: recovery_realm_id(),
        governance_generation: 0,
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access: arkret_wire::HistoryAccess::SinceJoin,
            stream_floors: vec![arkret_wire::StreamHistoryFloor {
                stream_ref: stream.clone(),
                oldest_position: floor,
            }],
        },
        visible_stream_heads: vec![arkret_wire::CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: 2,
            commit_id: rows[1].commit.commit_id.clone(),
        }],
        current_state_entries: vec![arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::MlsGroup { scope_ref: scope },
            revision: arkret_wire::CurrentRevision {
                commit_id: rows[1].commit.commit_id.clone(),
                stream_position: 2,
            },
            value: serde_json::to_value(current).unwrap(),
        }],
        created_at: crate::test_support::committed_event::fixture_time(60),
        signature: rows[0].commit.signature.clone(),
    };
    crate::test_support::committed_event::sign_fixture_snapshot(&mut snapshot);
    let base = if withheld {
        json!({"commit":rows[0].commit,"event_disclosure":{"status":"withheld"}})
    } else {
        serde_json::to_value(&rows[0]).unwrap()
    };
    let mut bodies = vec![serde_json::to_value(snapshot).unwrap(), base];
    if !withheld && floor <= 1 {
        let readable = arkret_wire::ReadableFloor {
            oldest_position: floor,
            floor_commit_id: rows[0].commit.commit_id.clone(),
            floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
        };
        bodies.extend([
            json!({"committed_events":[rows[0]],"readable_floor":readable,"truncated":false}),
            json!({"__key":true}),
            json!({"committed_events":[rows[1]],"readable_floor":readable,"truncated":false}),
        ]);
        if !fork {
            bodies.push(json!({"__key":true}));
        }
    }
    (bodies, rows)
}

fn recovery_http(
    bodies: Vec<serde_json::Value>,
    original: &CommittedEventFullView,
) -> (
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    std::sync::Arc<RecoverySource>,
    std::thread::JoinHandle<Vec<serde_json::Value>>,
) {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let (client, source) = rotation_fixture::connect(&base).unwrap();
    let (original_key, original_accepted_at) =
        recovery_original_source(&original.event, &original.commit);
    let server = std::thread::spawn(move || {
        let mut sent = Vec::with_capacity(bodies.len());
        for body in bodies {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0; 8192];
            let start = loop {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
                if let Some(index) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            let headers = String::from_utf8_lossy(&bytes[..start]).to_ascii_lowercase();
            assert!(headers.contains("authorization: bearer fixture-grant"));
            let len = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .map(|value| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while bytes.len() < start + len {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
            }
            let body = if body.get("__key").is_some() {
                let request: arkret_sdk::SignerKeysQueryRequestBody =
                    serde_json::from_slice(&bytes[start..start + len]).unwrap();
                assert_eq!(request.queries.len(), 1);
                assert!(request.queries[0].committed_event_ref().is_some());
                serde_json::to_value(arkret_sdk::SignerKeyQueryResponseBody {
                    endpoint_auth_bundles: vec![
                        crate::test_support::committed_event::endpoint_anchor()
                            .endpoint_auth_bundle
                            .clone(),
                    ],
                    recipient_actor_id: None,
                    request_id: request.request_id,
                    stream_ref: request.stream_ref,
                    recipient_account_id: request.recipient_account_id,
                    resolutions: vec![arkret_sdk::SignerKeyResolution::HistoricalResolved {
                        endpoint_auth_bundle_id:
                            crate::test_support::committed_event::endpoint_anchor()
                                .endpoint_auth_bundle
                                .endpoint_auth_bundle_id
                                .clone(),
                        selector: request.queries[0].clone(),
                        accepted_at: original_accepted_at,
                        key: original_key.clone(),
                    }],
                })
                .unwrap()
            } else {
                body
            };
            let bytes = serde_json::to_vec(&body).unwrap();
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",bytes.len()).unwrap();
            socket.write_all(&bytes).unwrap();
            sent.push(body);
        }
        sent
    });
    (client, source, server)
}

#[tokio::test]
async fn ordinary_recovery_actual_http_prefix_preserves_carriers_and_session_fence() {
    use arkret_sdk::http_client::own_station_results::OwnStationSessionSource;
    let (bodies, rows) = recovery_fixture(false, false, 1);
    let (client, source, server) = recovery_http(bodies, &rows[0]);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: recovery_realm_id(),
    };
    let tail = own_recovery_tail(client, &scope, &rows[0].event.event_id)
        .await
        .unwrap();
    assert_eq!(
        tail.full_rows().unwrap(),
        rows,
        "actual signed originals retain their admitted continuous prefix"
    );
    let old = source.snapshot().unwrap();
    *source.0.lock().unwrap() =
        arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot::new(
            old.binding().clone(),
            old.account_id().clone(),
            old.account_id().station_id.clone(),
            old.grant_ref().clone(),
            old.epoch(),
            "fixture-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
    assert!(
        tail.check_session().is_err(),
        "same-grant/epoch provider replacement invalidates held responses"
    );
    assert!(tail.full_rows().is_err());
    server.join().unwrap();
}

#[tokio::test]
async fn ordinary_recovery_actual_http_fork_withheld_and_floor_loss_fail_closed() {
    for (fork, withheld, floor, reason) in [
        (true, false, 1, "fork"),
        (false, true, 1, "withheld"),
        (false, false, 2, "floor"),
    ] {
        let (bodies, rows) = recovery_fixture(fork, withheld, floor);
        let (client, _, server) = recovery_http(bodies, &rows[0]);
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: recovery_realm_id(),
        };
        let error = match own_recovery_tail(client, &scope, &rows[0].event.event_id).await {
            Ok(_) => panic!("invalid recovery proof admitted"),
            Err(error) => error,
        };
        assert!(error.contains(reason), "{reason}: {error}");
        server.join().unwrap();
    }
}
#[tokio::test]
async fn ordinary_welcome_actual_exact_scan_late_session_publishes_no_checkpoint_or_consume() {
    use arkret_sdk::http_client::own_station_results::OwnStationSessionSource;
    use serde_json::json;
    let item = recovery_signed_rows(vec![(
        arkret_sdk::EventKind::MlsCommit.as_str().into(),
        recovery_commit_payload(
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x32; 32]),
            0,
        ),
    )])
    .remove(0);
    let floor = arkret_wire::ReadableFloor {
        oldest_position: item.commit.stream_position,
        floor_commit_id: item.commit.commit_id.clone(),
        floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
    };
    let bodies = vec![
        json!({"committed_events":[item],"readable_floor":floor,"truncated":false}),
        json!({"committed_events":[item],"readable_floor":floor,"truncated":false}),
        json!({"__key":true}),
    ];
    let (client, source, server) = recovery_http(bodies, &item);
    let mut delivery = welcome_delivery(arkret_wire::EndpointId::Device {
        device_id: device_id(),
    });
    delivery.effective_scope = item.event.scope_ref.clone();
    delivery.commit_event_ref = item.event.event_id.clone();
    let accepted = accepted_welcome_original(client, &delivery)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted.full().unwrap(),
        &item,
        "actual target scan was historically re-admitted"
    );
    let old = source.snapshot().unwrap();
    *source.0.lock().unwrap() =
        arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot::new(
            old.binding().clone(),
            old.account_id().clone(),
            old.account_id().station_id.clone(),
            old.grant_ref().clone(),
            old.epoch(),
            "fixture-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
    let path = temp_path("ordinary-late-welcome");
    let (state, shared) = handle(crate::state::LocalStateStore::with_path(path.clone()));
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: recovery_realm_id(),
    };
    let mut staged_checkpoint = checkpoint();
    staged_checkpoint.scope_key = scope.require_realm_id().unwrap().to_string();
    let error = record_joined_welcome_guarded(
        &state,
        &scope,
        staged_checkpoint,
        &item.event.event_id,
        &consume_command(),
        false,
        None,
        |store| accepted.check_install(store, &authority()),
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("session") || error.contains("changed"),
        "late actual carrier rejected: {error}"
    );
    assert!(
        shared
            .lock()
            .unwrap()
            .mls_checkpoint_for_scope(&scope)
            .is_none()
    );
    assert!(
        owed_bytes(&shared.lock().unwrap()).is_empty(),
        "no future consume obligation was created"
    );
    assert!(!path.exists(), "no durable write occurred");
    server.join().unwrap();
}

#[test]
fn ordinary_recovery_same_epoch_private_ratchet_change_cannot_replace_captured_base() {
    let mut expected = checkpoint();
    expected.group_state_event_id = Some(accepted_event());
    assert!(
        require_unchanged_recovery_base(&expected, &expected, &accepted_event(), expected.epoch)
            .is_ok()
    );
    let mut received = expected.clone();
    received.ciphertext_hex.push_str("00");
    assert_eq!(received.epoch, expected.epoch);
    assert_eq!(received.group_state_event_id, expected.group_state_event_id);
    let error =
        require_unchanged_recovery_base(&received, &expected, &accepted_event(), expected.epoch)
            .unwrap_err();
    assert!(error.contains("private ratchet"));
}
#[test]
fn ordinary_recovery_refreeze_rejects_changed_accepted_coordinates() {
    let mut requested = checkpoint();
    requested.group_state_event_id = Some(accepted_event());
    for field in 0..5 {
        let mut changed = requested.clone();
        match field {
            0 => changed.epoch += 1,
            1 => changed.group_state_event_id = None,
            2 => changed.scope_key.push('x'),
            3 => changed.group_id.push('x'),
            _ => changed.admission_epoch += 1,
        }
        assert!(refreeze_recovery_base(&changed, &requested).is_err());
        assert_eq!(requested.group_state_event_id, Some(accepted_event()));
    }
}

#[test]
fn ordinary_recovery_captures_latest_private_ratchet_after_authorized_read() {
    let mut requested = checkpoint();
    requested.group_state_event_id = Some(accepted_event());
    let mut received = requested.clone();
    received.ciphertext_hex.push_str("00");
    received.app_messages_observed += 1;
    let base = refreeze_recovery_base(&received, &requested).unwrap();
    assert_eq!(base, received);
    require_unchanged_recovery_base(&received, &base, &accepted_event(), base.epoch).unwrap();
    let mut later_receive = received.clone();
    later_receive.ciphertext_hex.push_str("11");
    assert!(
        require_unchanged_recovery_base(&later_receive, &base, &accepted_event(), base.epoch,)
            .is_err()
    );
    let mut advanced = received.clone();
    advanced.epoch += 1;
    assert!(refreeze_recovery_base(&advanced, &requested).is_err());
    let mut another_group = received.clone();
    another_group.group_id.push_str("other");
    assert!(refreeze_recovery_base(&another_group, &requested).is_err());
    let mut missing_base = requested.clone();
    missing_base.group_state_event_id = None;
    assert!(refreeze_recovery_base(&missing_base, &missing_base).is_err());
}
