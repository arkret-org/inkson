//! Exercise the native vault cuts with an actual recoverable MLS epoch zero.
use std::io::{BufRead, BufReader, Write};

use arkret_models_collaboration::mls_creator_bootstrap::*;
use arkret_models_kernel::authority_commit::*;
use arkret_signatures::webvh::{
    ServiceInceptionInput, ServiceRotationInput, prepare_service_inception_with_did_key_seed,
    prepare_service_rotation,
};
use arkret_wire::{DidUrl, StreamCommit};
use ed25519_dalek::SigningKey;

use super::*;

fn staged_unit(
    did: &str,
) -> (
    OrdinaryRealmBootstrapUnitSubmission,
    MlsCreatorBootstrapRecord,
) {
    let events = signed_founding_events(did);
    let signer = test_signer();
    let actor = events[0].event().actor_id.clone();
    let scope = events[1].event().scope_ref.clone();
    let device = arkret_sdk::DeviceId::new(DEVICE.to_owned()).unwrap();
    let intent = MlsCreatorBootstrapIntent::new(
        actor.clone(),
        scope.clone(),
        device.clone(),
        DidUrl::new(signer.verification_method().to_owned()).unwrap(),
    )
    .unwrap();
    let now = crate::clock::now_utc_millis();
    // The Station may observe the device slightly ahead of the creator's clock.
    // The staged epoch and its recovery must both accept the original cut.
    let observed = now + jiff::SignedDuration::from_secs(1);
    let authorization = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [23; 32]);
    let projection = arkret_models_crypto::VerifiedDeviceProjection {
        device_signing_key_did: arkret_sdk::DidKey::new(format!(
            "did:key:{}",
            signer.public_key_multibase().unwrap()
        ))
        .unwrap(),
        hpke_key: arkret_sdk::NonEmptyString::new("hpke-test").unwrap(),
        device_authorize_event_id: authorization.clone(),
        authorized_device_generation: 1,
        authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
            not_before: now,
            expires_at: None,
        },
        attested_at: observed,
        expires_at: observed + jiff::SignedDuration::from_secs(30),
    };
    let evidence =
        MlsCreatorBootstrapDeviceAuthority::from_verified_projection(&intent, projection, 1, now)
            .unwrap();
    let (private, summary) = crate::mls::runtime::generate_creator_epoch_zero(
        &scope,
        actor.as_account_id().unwrap(),
        &device,
        &intent.binding().unwrap(),
        "vault-test",
        Some(&authorization),
    )
    .unwrap();
    let mut genesis = crate::mls::runtime::freeze_creator_genesis_core(&intent, &summary).unwrap();
    signer
        .sign_sdk_event_with_context(
            &mut genesis,
            crate::event_signer::ProducerProofContext::new()
                .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();
    let mut unit = OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: serde_json::from_value(json!("01904100-0000-7000-8000-000000000002"))
            .unwrap(),
        events: events
            .iter()
            .map(|e| arkret_wire::EventAdmissionSubmission::new(e.event().clone()))
            .collect(),
    };
    unit.events.push(
        arkret_wire::EventAdmissionSubmission::with_genesis_material(
            genesis.event().clone(),
            summary.public_material(),
        ),
    );
    let epoch = MlsCreatorBootstrapEpochZero::new(
        &intent,
        &evidence,
        serde_json::to_vec(&private).unwrap(),
        summary.group_info_bytes,
        summary.ratchet_tree_bytes,
        genesis,
    )
    .unwrap();
    let record = MlsCreatorBootstrapRecord::stage(
        intent,
        evidence,
        epoch,
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit.clone()),
        None,
    )
    .unwrap();
    (unit, record)
}

fn sign_receipt(
    unit: &OrdinaryRealmBootstrapUnitSubmission,
    method: &DidUrl,
    seed: u8,
) -> Vec<StreamCommit> {
    let mut slots = Vec::<StreamCommit>::new();
    for (i, slot) in unit.events.iter().enumerate() {
        let mut item = commit_for(&slot.event, i as u64);
        item.committed_at = crate::clock::now_utc_millis();
        item.previous_commit_ref = slots.last().map(|c| c.commit_id.clone());
        item.authority_ref = arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            unit.events[0].event.event_id.clone(),
        );
        item.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            &item.canonical_id_bytes().unwrap(),
        ));
        item.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&item, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            method.clone(),
            item.committed_at,
            &SigningKey::from_bytes(&[seed; 32]),
        )
        .unwrap();
        slots.push(item);
    }
    slots
}

#[tokio::test]
async fn realm_bootstrap_epoch_zero_closes_in_two_writes_and_recovers_from_resolution_failure() {
    let now = crate::clock::now_utc_millis();
    let first = prepare_service_inception_with_did_key_seed(
        &mut rand_core::UnwrapErr(getrandom::SysRng),
        &ServiceInceptionInput {
            principal_endpoint: &"https://principal.example/".parse().unwrap(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: now - jiff::SignedDuration::from_secs(10),
            did_key_fragment: Some("first"),
        },
        &[1; 32],
    )
    .unwrap();
    let (unit, staged) = staged_unit(&first.did);
    let owner = staged.intent().owner_actor_id();
    let account = owner.as_account_id().unwrap();
    let home = &account.station_id;
    let scope = staged.intent().effective_scope();
    let old = DidUrl::new(first.did_key_id.clone()).unwrap();
    let new = DidUrl::new(format!("{}#second", first.did)).unwrap();
    let mut log = vec![first.log_entry.clone()];
    let resolve = |log: &[Value]| {
        arkret_identity::build_authenticated_webvh_service_resolution(
            home.clone(),
            "station".into(),
            serde_json::from_value(log.last().unwrap()["state"].clone()).unwrap(),
            log.to_vec(),
            vec![],
            now,
        )
        .unwrap()
    };
    let original = resolve(&log);
    let key = |seed| {
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .as_bytes(),
        )
    };
    let mut state = log[0]["state"].clone();
    state["verificationMethod"].as_array_mut().unwrap().push(
        json!({"id":new,"type":"Multikey","controller":first.did,"publicKeyMultibase":key(2)}),
    );
    state["assertionMethod"] = json!([new]);
    let rotation = prepare_service_rotation(&ServiceRotationInput {
        did: &first.did,
        previous_entries: &log,
        state: &state,
        current_update_seed: &first.next_update_key_seed,
        next_update_public_key_multibase: &key(3),
        version_created_at: now - jiff::SignedDuration::from_secs(2),
    })
    .unwrap();
    log.push(rotation.log_entry);
    let updated = resolve(&log);
    for (warm, method, seed, resolution, interrupted) in [
        (true, &old, 1, &original, false),
        (false, &old, 1, &original, false),
        (true, &new, 2, &updated, false),
        (false, &old, 1, &original, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outbound.json");
        let vault = InksonOutboundStore::for_test_path(path.clone());
        let cache = garth::StationHistoryCache::default();
        if warm {
            cache.remember(home, original.clone()).unwrap();
        }
        let floor = arkret_identity::VerifiedStationHistory::verify(resolution.clone(), home, now)
            .unwrap()
            .commitment();
        cache.observe(home, &floor).unwrap();
        let submission = QueuedSubmission::realm_bootstrap(unit.clone()).unwrap();
        let frozen = vault
            .stage_founding(
                submission,
                unit.idempotency_key.as_uuid().to_string(),
                Some(staged.clone()),
            )
            .await
            .unwrap();
        let mut terminal = frozen.clone();
        let commits = sign_receipt(&unit, method, seed);
        terminal
            .submission
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                OrdinaryRealmBootstrapAcceptanceOutcome {
                    unit_kind: unit.unit_kind,
                    status: AggregateAcceptanceStatus::Committed,
                    commits: commits.clone(),
                },
            ))
            .unwrap();
        terminal.status = SendQueueStatus::Committed;
        terminal.settled_at = Some(crate::clock::now_utc_millis());
        let client = |addr| {
            arkret_sdk::http_client::Client::builder(format!("http://{addr}/").parse().unwrap())
                .allow_insecure_localhost()
                .build()
                .unwrap()
        };
        if interrupted {
            let offline = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let http = client(offline.local_addr().unwrap());
            drop(offline);
            assert!(
                cache
                    .verify_bootstrap(&http, account, &unit, &commits, None)
                    .await
                    .is_err()
            );
            vault
                .retain_founding_result(&frozen, &terminal)
                .await
                .unwrap();
            let reopened = InksonOutboundStore::for_test_path(path.clone());
            assert!(
                reopened
                    .check_creator_ready_slot(scope, staged.genesis_event_id())
                    .await
                    .is_err()
            );
            assert_eq!(
                reopened.creator_record(owner, scope).await.unwrap(),
                Some(staged.clone())
            );
            assert!(reopened.unsettled_items().await.unwrap().is_empty());
            terminal = reopened
                .terminal_item(staged.queue_id())
                .await
                .unwrap()
                .unwrap();
        }
        let garth::SubmissionState::UnitCommitted { outcome } = &terminal.submission.state else {
            panic!()
        };
        let SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(receipt) = outcome.as_ref()
        else {
            panic!()
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http = client(listener.local_addr().unwrap());
        let body = serde_json::to_string(resolution).unwrap();
        let server = if warm && seed == 1 {
            drop(listener);
            None
        } else {
            listener.set_nonblocking(true).unwrap();
            Some(std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut socket = loop {
                    if let Ok((socket, _)) = listener.accept() {
                        break socket;
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(std::time::Duration::from_millis(5));
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut lines = BufReader::new(&socket).lines();
                assert!(
                    lines
                        .next()
                        .unwrap()
                        .unwrap()
                        .starts_with("GET /_arkret/open/services/")
                );
                for line in lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }))
        };
        cache
            .verify_bootstrap(&http, account, &unit, &receipt.commits, None)
            .await
            .unwrap();
        if let Some(server) = server {
            server.join().unwrap();
        }
        let view = founding_view(&unit, &receipt.commits).unwrap();
        assert!(view.entries.iter().any(|row| matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MlsGroup { .. },
                ..
            }
        )));
        crate::mls::runtime::restore_creator_epoch_zero(
            staged.epoch_zero().unwrap(),
            staged.intent(),
            "vault-test",
        )
        .unwrap();
        let mut ready = staged.clone();
        ready.publish_verified(receipt.commits.clone()).unwrap();
        vault.finish_creator(&staged, ready).await.unwrap();
        assert!(
            vault
                .check_creator_ready_slot(scope, staged.genesis_event_id())
                .await
                .unwrap()
                .is_some()
        );
        let saved: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(saved["commit_position"], if interrupted { 3 } else { 2 });
    }
}
