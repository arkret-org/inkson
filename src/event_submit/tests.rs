use std::collections::BTreeSet;

use serde_json::json;

use super::*;

pub(super) const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
const OTHER_REALM: &str = "ak:realm:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk";
const PRINCIPAL: &str = "did:web:alice.example";
const PRINCIPAL_CORE: &str = "ak:did_core:web:alice.example";
const DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000000001";

fn realm_id(value: &str) -> arkret_sdk::RealmId {
    arkret_sdk::RealmId::new(value.to_owned()).unwrap()
}

fn test_authority() -> arkret_sdk::AccountId {
    crate::test_support::authority_at_station(
        PRINCIPAL_CORE,
        crate::test_support::SERVER_STATION_ID,
    )
}

pub(super) fn account_actor() -> arkret_sdk::ActorId {
    arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        crate::mls_api_helpers::principal_core_id(PRINCIPAL).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
    ))
}

/// A committed Event as the Station hands it back.
///
/// A producer Event carries no chain position, predecessor or logical clock,
/// so the fixture has nothing to invent beyond the content itself.
fn event_with_kind(event_id: &str, realm: &str, kind: &str, payload: Value) -> arkret_sdk::Event {
    let mut value = json!({
        "event_id": event_id,
        "kind": kind,
        "scope_ref": {"kind": "realm", "realm_id": realm},
        "actor_id": account_actor(),
        "created_at": "2026-05-19T00:00:00.000Z",
        "payload": payload
    });
    if kind == "ak.realm.create" {
        value["scope_ref"] = json!({ "kind": "realm_genesis" });
    }
    serde_json::from_value(value).unwrap()
}

pub(super) fn message_intent(realm: &str, strand_id: &str) -> EventIntent {
    serde_json::from_value(json!({
        "kind": "ak.message.create",
        "scope_ref": {"kind": "realm", "realm_id": realm},
        "actor_id": account_actor(),
        "created_at": "2026-05-19T00:00:00.000Z",
        "payload": {
            "strand_id": strand_id,
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "hello"}
        }
    }))
    .unwrap()
}

pub(super) fn test_signer() -> crate::event_signer::InksonEventSigner {
    crate::event_signer::build_ed25519_device_signer([73; 32], PRINCIPAL, DEVICE)
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn accepted_setup_policy_uses_promoted_account_before_runtime_commit() {
    use std::sync::Arc;

    let fixture = crate::test_support::committed_event::endpoint_anchor();
    let account = fixture.account.clone();
    let device = fixture.device_id.clone();
    let principal = fixture.anchor.did().clone();
    let _scope =
        crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&account, &device)));
    let signer = Arc::new(crate::event_signer::build_ed25519_device_signer(
        fixture.device_signing_key.to_bytes(),
        principal.as_str(),
        device.as_str(),
    ));
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer.clone()));
    let previous_proof_mode = crate::operation::current_proof_mode();
    crate::operation::set_proof_mode(crate::operation::ProofMode::RealEd25519);
    crate::identity::device_directory::reset_session_cache();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let (_guard, persisted) = crate::test_support::retain_anchor(now).await;
    assert!(
        crate::identity::device_directory::restore_persisted_device_authoring_authority(
            crate::identity::device_directory::cache_epoch(),
            &account,
            &device,
            &persisted,
        )
    );

    let key_material = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        &crate::recovery_crypto::format_recovery_key(&[7; 32]),
        "",
        0,
    )
    .unwrap();
    let policy: arkret_sdk::RecoveryPolicy = serde_json::from_value(
        crate::recovery_flow::build_signed_genesis_recovery_policy_for_session_device(
            &principal,
            &account,
            "ak:trust_domain:test",
            &device,
            &key_material,
        )
        .unwrap(),
    )
    .unwrap();
    let operation = crate::operation::TypedOperationBuilder::new_for_station::<
        arkret_sdk::event_spec::PolicySet,
    >(
        REALM,
        account.principal_id.as_str(),
        account.station_id.clone(),
        arkret_sdk::PolicySetStatePayload {
            recovery_policy_certificate: None,
            policy_id: policy.policy_id.clone(),
            expected_commit_id: None,
            value: arkret_sdk::PolicySetValue::Recovery(Box::new(policy)),
        },
    )
    .build_sdk_event("inkson-recovery-policy")
    .unwrap();

    for previous_principal in ["did:web:previous-account.example", principal.as_str()] {
        let previous_did = arkret_sdk::Did::new(previous_principal).unwrap();
        let previous_authority = arkret_sdk::AccountId::new(
            arkret_sdk::project_did_to_core_id(&previous_did).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:previous-station.example").unwrap(),
        );
        let previous = crate::config::ActiveAccountContext::new(
            "ak:profile:previous".to_owned(),
            previous_authority,
            realm_id(REALM),
            arkret_sdk::PrincipalResolutionProjection {
                did: previous_did,
                method_history_head: "previous-head".into(),
                version_id: "previous-version".into(),
                resolution_event_ref: "previous-event".into(),
                updated_at: now,
            },
            device.clone(),
            url::Url::parse("https://previous-station.example/").unwrap(),
        )
        .unwrap();
        let accepted = crate::config::ActiveAccountContext::new(
            "ak:profile:accepted".to_owned(),
            account.clone(),
            realm_id(REALM),
            arkret_sdk::PrincipalResolutionProjection {
                did: principal.clone(),
                method_history_head: "accepted-head".into(),
                version_id: "accepted-version".into(),
                resolution_event_ref: "accepted-event".into(),
                updated_at: now,
            },
            device.clone(),
            url::Url::parse("https://accepted-station.example/").unwrap(),
        )
        .unwrap();
        let mut state = crate::state::isolated_store_for_tests("accepted-policy-runtime-handoff");
        state.begin_pending_login(&device, None);
        state.switch_active_account(&accepted).unwrap();
        state.set_device_authoring_authority(Some(persisted.clone()));
        crate::secure_key_store::UserLocalStore::new(account.clone(), device.clone())
            .unwrap()
            .activate();
        crate::event_signer::activate_device_signer_from_seed_for_device(
            fixture.device_signing_key.to_bytes(),
            None,
            Some(device.as_str()),
        )
        .unwrap();
        crate::event_signer::bind_active_signer_principal_device_id(&principal, device.as_str())
            .unwrap();
        let app = glory::ui::App::memory();
        let configuration = crate::config::ClientConfig::authenticated(
            previous.clone(),
            "previous-credential".into(),
        );
        let directory = tempfile::tempdir().unwrap();
        let context = crate::presentation::InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    directory.path().join("config.json"),
                ),
                config: configuration,
                state_store: crate::presentation::SharedStateStore::new(state),
                initial_credential: "previous-credential".into(),
                realm_tree_nodes: vec![],
            },
            crate::routes::Route::Dashboard,
            |_| {
                Box::pin(async {
                    crate::runtime::session::CurrentSessionRefresh::retry_later("test")
                })
            },
        );
        app.scope().retain(context.clone()).unwrap();
        let submitter = app.scope().owner().enter(|| {
            let api =
                crate::transport::TransportClient::unauthenticated("http://127.0.0.1:9/").unwrap();
            api.event_submitter().unwrap()
        });
        let authored = submitter.author_for_direct_submission(&operation).await
            .expect("accepted setup must sign its recovery policy while the previous runtime account is retained");
        assert_eq!(
            authored.event().actor_id,
            arkret_sdk::ActorId::account(account.clone())
        );
        assert_eq!(authored.event().kind, arkret_sdk::EventKind::PolicySet);
        let submissions = submitter
            .prepare_initial_submissions(&[authored])
            .await
            .unwrap();
        assert_eq!(submissions.len(), 1);

        // A real replacement after capture remains fenced even with cached evidence.
        let other = arkret_sdk::AccountId::new(
            account.principal_id.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:replaced-station.example").unwrap(),
        );
        crate::secure_key_store::set_active_device_seed_scope(Some((&other, &device)));
        assert!(
            submitter
                .author_for_direct_submission(&operation)
                .await
                .is_err()
        );
        crate::secure_key_store::set_active_device_seed_scope(Some((&account, &device)));
        let mut other_account = accepted.clone();
        other_account.authority = other;
        other_account.profile_id = "ak:profile:replaced".to_owned();
        submitter.state_store.as_ref().unwrap().write(|state| {
            state.switch_active_account(&other_account).unwrap();
        });
        let error = submitter
            .author_for_direct_submission(&operation)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("account fence"));
    }
    crate::identity::device_directory::reset_session_cache();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
    crate::operation::set_proof_mode(previous_proof_mode);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn device_authoring_requeries_only_across_a_same_session_device_refresh() {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    for (fault, expected_queries) in [
        ("device-refresh", 2),
        ("device-refresh-negative", 2),
        ("expired-observation", 1),
        ("session-replacement", 1),
        ("account-change", 1),
        ("signer-change", 1),
        ("revoked", 1),
        ("continuous-refresh", 3),
    ] {
        let fixture = crate::test_support::committed_event::endpoint_anchor();
        let account = fixture.account.clone();
        let device = fixture.device_id.clone();
        let principal = fixture.anchor.did().clone();
        let _scope =
            crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&account, &device)));
        let signer = Arc::new(crate::event_signer::build_ed25519_device_signer(
            fixture.device_signing_key.to_bytes(),
            principal.as_str(),
            device.as_str(),
        ));
        let _signer = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer.clone()));
        crate::identity::device_directory::reset_session_cache();
        crate::identity::authoring_generation::reset_verified_authoring_generations();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let _guard = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(Arc::new(
            garth::MemorySecureKeyStore::default(),
        ));
        let outcome = crate::test_support::committed_event::anchor_directory(now);
        if fault == "expired-observation" {
            use crate::identity::device_directory as directory;
            directory::cache_accepted_device_evidence_from_outcome(
                directory::cache_epoch(),
                &outcome,
                &account,
                device.as_str(),
            )
            .unwrap();
            directory::expire_device_observation_for_test(&account, &device);
            assert!(
                crate::event_signer::cached_active_event_proof_context(
                    arkret_sdk::DigestSuite::Sha256
                )
                .is_ok()
            );
            assert!(
                directory::cached_device_authorize_event_id(&account.to_string(), device.as_str())
                    .is_none()
            );
        }
        let body = serde_json::to_vec(&outcome).unwrap();
        let mut unavailable = outcome.clone();
        unavailable.device_keys.clear();
        unavailable.endpoint_auth_bundles.clear();
        unavailable
            .failures
            .make_present()
            .push(arkret_models_crypto::QueryFailure {
                account_id: Some(account.clone()),
                device_id: Some(device.clone()),
                reason_code: arkret_models_crypto::QueryFailureReason::DeviceResultUnavailable,
                retry_after_ms: None,
            });
        let unavailable_body = serde_json::to_vec(&unavailable).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let http = arkret_sdk::http_client::Client::builder(
            format!("http://{}/", listener.local_addr().unwrap())
                .parse()
                .unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        let query_account = account.clone();
        let query_device = device.clone();
        let server = std::thread::spawn(move || {
            for query in 0..expected_queries {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < deadline,
                                "expected a fresh keys query: {fault}"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("keys fixture listener failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let (header_end, length) = loop {
                    let mut chunk = [0u8; 4096];
                    let read = stream.read(&mut chunk).unwrap();
                    assert!(read > 0 && request.len() < 65536);
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&request[..end]).unwrap();
                        assert!(headers.starts_with("POST /_arkret/self/keys/lookup HTTP/1.1"));
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        break (end + 4, length);
                    }
                };
                while request.len() < header_end + length {
                    let mut chunk = [0u8; 4096];
                    let read = stream.read(&mut chunk).unwrap();
                    assert!(read > 0);
                    request.extend_from_slice(&chunk[..read]);
                }
                let request: arkret_models_crypto::KeysQueryRequestBody =
                    serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                assert_eq!(request.device_key_selectors.len(), 1);
                assert_eq!(request.device_key_selectors[0].account_id, query_account);
                assert_eq!(
                    request.device_key_selectors[0].device_ids,
                    vec![query_device.clone()]
                );
                if query > 0 {
                    assert!(crate::identity::authoring_generation::cached_principal_authoring_generation(
                        &query_account, query_device.as_str(),
                    ).is_none(), "discarded query must not install a generation");
                }
                if fault == "continuous-refresh"
                    || (matches!(fault, "device-refresh" | "device-refresh-negative") && query == 0)
                {
                    crate::identity::device_directory::fence_device_refresh();
                } else if fault == "session-replacement" {
                    crate::identity::device_directory::reset_session_cache();
                } else if fault == "account-change" {
                    let other = arkret_sdk::AccountId::new(
                        query_account.principal_id.clone(),
                        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example")
                            .unwrap(),
                    );
                    crate::secure_key_store::set_active_device_seed_scope(Some((
                        &other,
                        &query_device,
                    )));
                } else if fault == "signer-change" {
                    crate::event_signer::replace_active_signer(Some(Arc::new(
                        crate::event_signer::build_ed25519_device_signer(
                            [74; 32],
                            principal.as_str(),
                            query_device.as_str(),
                        ),
                    )));
                }
                let body =
                    if fault == "revoked" || (fault == "device-refresh-negative" && query == 0) {
                        &unavailable_body
                    } else {
                        &body
                    };
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
            }
            expected_queries
        });
        let submitter = EventSubmitter::new(http).with_authority(account.clone());
        let result = submitter
            .mls_device_authorization(&account, &device, None)
            .await;
        assert_eq!(server.join().unwrap(), expected_queries);
        let expects_success = matches!(
            fault,
            "device-refresh" | "device-refresh-negative" | "expired-observation"
        );
        assert_eq!(result.is_ok(), expects_success, "{fault}");
        let generation =
            crate::identity::authoring_generation::cached_principal_authoring_generation(
                &account,
                device.as_str(),
            );
        assert_eq!(generation.is_some(), expects_success, "{fault}");
        if let Some(generation) = generation {
            assert_eq!(generation.generation_ref, "1");
            let authorization = result.unwrap();
            let other = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [35; 32]);
            assert!(
                submitter
                    .mls_device_authorization(&account, &device, Some(&other))
                    .await
                    .is_err()
            );
            assert_eq!(
                submitter
                    .mls_device_authorization(&account, &device, Some(&authorization))
                    .await
                    .unwrap(),
                authorization
            );
            let realm = realm_id(REALM);
            let create =
                arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [17; 32]);
            let sidecar = arkret_sdk::RealmId::from_event_id(&create);
            let scope = arkret_sdk::ScopeRef::Realm {
                realm_id: sidecar.clone(),
            };
            let digest = arkret_sdk::sidecar_participant_authority_digest(
                &sidecar,
                &realm,
                &account,
                &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [81; 32]),
                &[],
            )
            .unwrap();
            let binding =
                arkret_sdk::MlsGovernanceBindingPayload::sidecar(sidecar, None, 0, 0, 0, digest)
                    .unwrap();
            let (checkpoint, summary) = crate::mls::runtime::generate_creator_epoch_zero(
                &scope,
                &account,
                &device,
                &binding,
                "local-test-checkpoint-secret",
                Some(&authorization),
            )
            .unwrap();
            assert_eq!(checkpoint.epoch, 0);
            assert_eq!(
                summary.creator_leaf_authority.authorization_event_ref,
                authorization
            );
            assert_eq!(
                summary.creator_leaf_authority.endpoint,
                arkret_sdk::EndpointId::Device {
                    device_id: device.clone()
                }
            );
            assert_eq!(
                summary.group_id,
                scope.canonical_mls_group_id().unwrap().as_str()
            );
            assert!(!summary.group_info_bytes.is_empty());
            assert!(!summary.ratchet_tree_bytes.is_empty());
        }
        crate::identity::device_directory::reset_session_cache();
        crate::identity::authoring_generation::reset_verified_authoring_generations();
    }
}

/// Finalize and sign one intent the way production does: the identity is
/// derived from the finished content, then a single producer proof is added.
pub(super) fn author_and_sign(
    intent: EventIntent,
    signer: &crate::event_signer::InksonEventSigner,
) -> arkret_sdk::AuthoredEvent {
    let mut event = intent
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    sign_finalized_event(&mut event, |unsigned| {
        signer
            .sign_sdk_event_with_context(
                unsigned,
                crate::event_signer::ProducerProofContext::new()
                    .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
            )
            .map_err(anyhow::Error::from)
    })
    .unwrap();
    event
}

fn detached_signature(
    _context: arkret_wire::DetachedSignatureContext,
) -> arkret_wire::DetachedObjectSignature {
    arkret_wire::DetachedObjectSignature {
        verification_method: arkret_wire::DidUrl::new("did:web:authority.example#key-1").unwrap(),
        created_at: "2026-05-19T00:00:01.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap(),
        signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
    }
}

/// One authority-signed commit that covers `event` at `position` of the
/// Event's own scope stream.
pub(super) fn commit_for(event: &arkret_sdk::Event, position: u64) -> arkret_wire::StreamCommit {
    arkret_wire::StreamCommit {
        commit_id: arkret_wire::StreamCommitId::from_digest([position as u8 + 1; 32]),

        stream_ref: arkret_wire::StreamRef::from_scope(
            &event.scope_ref,
            Some(event.require_realm_id().unwrap().clone()),
        )
        .unwrap(),
        stream_position: position,
        previous_commit_ref: (position > 0)
            .then(|| arkret_wire::StreamCommitId::from_digest([position as u8; 32])),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            arkret_wire::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9; 32]),
        ),
        committed_at: "2026-05-19T00:00:02.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap(),
        producer_signer_fact_digest: None,
        signature: detached_signature(arkret_wire::DetachedSignatureContext::StreamCommit),
    }
}

fn local_state_store(tag: &str) -> crate::state::LocalStateStore {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    crate::state::LocalStateStore::with_path(
        std::env::temp_dir().join(format!("inkson-event-submit-{tag}-{stamp}.json")),
    )
}

// ───────────────────────────── authoring gates ─────────────────────────────

#[test]
fn founding_realm_bypasses_only_its_own_local_detail_freshness_gap() {
    let founding = realm_id(REALM);

    assert!(!local_detail_blocks_authoring(
        Some(&founding),
        founding.as_str(),
        true,
    ));
    assert!(local_detail_blocks_authoring(
        Some(&founding),
        OTHER_REALM,
        true,
    ));
    assert!(local_detail_blocks_authoring(None, founding.as_str(), true));
    assert!(!local_detail_blocks_authoring(
        None,
        founding.as_str(),
        false
    ));
}

#[test]
fn recovery_gate_cache_key_binds_the_complete_account_and_device() {
    let device_id = "ak:device:01964137-0000-7000-8000-0000000000a1";
    let authority = test_authority();
    let other_station = crate::test_support::authority_at_station(
        PRINCIPAL_CORE,
        "ak:did_core:web:other-station.example",
    );
    assert_ne!(
        recovery_gate_account_cache_key(&authority, device_id),
        recovery_gate_account_cache_key(&other_station, device_id)
    );
    assert_ne!(
        recovery_gate_account_cache_key(&authority, device_id),
        recovery_gate_account_cache_key(&authority, DEVICE)
    );
    assert!(recovery_gate_account_cache_key(&authority, "invalid-device").is_none());
}

#[test]
fn account_authority_client_allows_only_insecure_loopback() {
    assert!(account_authority_http_client("http://localhost:8787").is_ok());
    assert!(account_authority_http_client("http://127.0.0.1:8787").is_ok());
    assert!(account_authority_http_client("http://accounts.example").is_err());
}

/// The grant's issuer signature is the Event envelope proof: no nested grant
/// proof exists on the wire, and validating the payload must not add one.
#[test]
fn capability_payload_validation_reads_the_intent_without_changing_it() {
    let basis = crate::operation::ak_ops::IssuerRealmAuthorityBasis {
        authority_generation: 0,
        authority_event_ref: arkret_sdk::EventId::new(
            "ak:event:ASgi2U7PbVyNs4UpiQAoXKoHv84g07gpBvuddCGiMMG1",
        )
        .unwrap(),
    };
    let operation = crate::operation::ak_ops::capability_grant_actions(
        REALM,
        PRINCIPAL,
        &crate::test_support::authority("did:web:bob.example"),
        &["ak.message.create"],
        None,
        Value::Null,
        &basis,
    )
    .unwrap()
    .build_sdk_event("inkson")
    .unwrap();
    let before = operation.intent().clone();

    validate_capability_grant_payload(operation.intent()).unwrap();

    assert_eq!(operation.intent(), &before);
    assert!(before.payload()["grant"].get("proofs").is_none());
}

#[tokio::test]
async fn event_actor_station_must_match_the_captured_authority() {
    let intent = message_intent(
        REALM,
        "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
    );
    let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:9/".parse().unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();

    let error = EventSubmitter::new(http)
        .with_authority(test_authority())
        .author_independent_events(vec![intent])
        .await
        .expect_err("an actor at another Station must not be authored");

    let detail = format!("{error:#}");
    assert!(
        detail.contains("but the authenticated account is hosted at"),
        "unexpected authoring error: {detail}"
    );
}

// ─────────────────────────── retry classification ──────────────────────────

#[test]
fn a_transport_failure_is_retryable_and_keeps_its_cause() {
    let error = anyhow::Error::new(arkret_sdk::http_client::Error::Http(
        "browser offline".to_owned(),
    ))
    .context("submit queued Event");

    assert_eq!(outbound_retry_delay(&error), Some(Duration::from_secs(1)));
    assert!(format!("{error:#}").contains("browser offline"));
}

#[test]
fn wasm_string_only_transport_error_remains_retryable() {
    let error =
        anyhow::anyhow!("resolve authoring generation: HTTP request failed: error sending request");

    assert_eq!(outbound_retry_delay(&error), Some(Duration::from_secs(1)));
}

#[test]
fn a_deterministic_refusal_is_never_retried_locally() {
    let error = anyhow::anyhow!("the Station refused this Event with a policy error");

    assert_eq!(outbound_retry_delay(&error), None);
}

// ──────────────────────────── queue projections ────────────────────────────

/// Build one queue snapshot out of frozen submissions plus their statuses.
fn snapshot_of(
    items: Vec<(arkret_sdk::AuthoredEvent, SendQueueStatus)>,
) -> garth::SendQueueSnapshot {
    let mut queue = garth::SendQueue::default();
    let now = arkret_canonical::Timestamp::now();
    for (event, _) in &items {
        let submission = if event.event().kind == arkret_sdk::EventKind::MlsCommit {
            QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::MlsCommit(
                arkret_wire::MlsCommitSubmission {
                    mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
                        QUEUED_COMMIT_BYTES,
                        QUEUED_COMMIT_BYTES,
                    )),
                    commit_event: event.event().clone(),
                    approval_signatures: None,
                    recovery_source: None,
                    welcomes: vec![],
                    idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
                        1_760_000_000_000,
                    ))
                    .unwrap(),
                },
            ))
            .unwrap()
        } else if event.event().kind == arkret_sdk::EventKind::MlsGenesis {
            let mut inner = arkret_wire::EventAdmissionSubmission::new(event.event().clone());
            inner.mls_group_state_material = Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
                QUEUED_COMMIT_BYTES,
                QUEUED_COMMIT_BYTES,
            ));
            QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(inner)).unwrap()
        } else {
            event_submission(event).unwrap()
        };
        queue.enqueue(submission, now).unwrap();
    }
    let mut snapshot = queue.snapshot();
    for (queued, (event, status)) in snapshot.items.iter_mut().zip(items.iter()) {
        queued.status = *status;
        if *status == SendQueueStatus::Committed {
            queued.submission.state = garth::SubmissionState::Committed {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: Box::new(commit_for(event.event(), 0)),
            };
        }
    }
    snapshot
}

#[test]
fn pending_chat_projection_ignores_settled_items_and_other_conversations() {
    let signer = test_signer();
    let strand = "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h";
    let other_strand = "ak:strand:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl43vyk";

    let pending = author_and_sign(message_intent(REALM, strand), &signer);
    let committed_send = author_and_sign(
        message_intent(REALM, strand).with_created_at(
            "2026-05-19T00:00:05.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
        ),
        &signer,
    );
    let other_strand_send = author_and_sign(message_intent(REALM, other_strand), &signer);

    let snapshot = snapshot_of(vec![
        (pending.clone(), SendQueueStatus::Queued),
        (committed_send, SendQueueStatus::Committed),
        (other_strand_send, SendQueueStatus::Queued),
    ]);

    assert_eq!(
        pending_chat_items(&snapshot, REALM, strand)
            .map(|item| item.event_id().to_string())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([pending.event_id().to_string()]),
        "only the unsettled send in this Strand is pending"
    );
}

#[test]
fn the_genesis_lane_projection_counts_committed_and_unsettled_attempts() {
    let signer = test_signer();
    let binding =
        arkret_sdk::MlsGovernanceBindingPayload::realm(realm_id(REALM), None, 0, 0, 0).unwrap();
    let creator = arkret_sdk::MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: arkret_sdk::Base64UrlString::new(
            arkret_sdk::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&[73; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
        )
        .unwrap(),
        endpoint: arkret_sdk::EndpointId::Device {
            device_id: arkret_sdk::DeviceId::new(DEVICE).unwrap(),
        },
        authorization_event_ref: arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [74; 32],
        ),
    };
    let genesis_intent: EventIntent = serde_json::from_value(json!({
        "kind": "ak.mls.genesis",
        "scope_ref": {"kind": "realm", "realm_id": REALM},
        "actor_id": account_actor(),
        "created_at": "2026-05-19T00:00:00.000Z",
        "payload": {
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref": format!("ak:blob:sha256:{}", "11".repeat(32)),
            "ratchet_tree_ref": format!("ak:blob:sha256:{}", "22".repeat(32)),
            "governance_binding": binding,
            "creator_leaf_authority": creator
        }
    }))
    .unwrap();
    let genesis = author_and_sign(genesis_intent, &signer);

    let queued = snapshot_of(vec![(genesis.clone(), SendQueueStatus::Queued)]);
    assert!(durable_mls_genesis_for_realm_from_snapshot(&queued, REALM));

    let committed = snapshot_of(vec![(genesis.clone(), SendQueueStatus::Committed)]);
    assert!(
        durable_mls_genesis_for_realm_from_snapshot(&committed, REALM),
        "the window between commit and local projection is not absence"
    );

    let foreign = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [75; 32],
        )),
    };
    let mut foreign_intent = serde_json::to_value(EventIntent::from_authored(&genesis)).unwrap();
    foreign_intent["scope_ref"] = serde_json::to_value(&foreign).unwrap();
    foreign_intent["payload"]["governance_binding"] = serde_json::to_value(
        arkret_sdk::MlsGovernanceBindingPayload::new(foreign, None, 0, 0, 0).unwrap(),
    )
    .unwrap();
    let foreign_genesis = author_and_sign(serde_json::from_value(foreign_intent).unwrap(), &signer);
    for status in [SendQueueStatus::Queued, SendQueueStatus::Committed] {
        assert!(
            !durable_mls_genesis_for_realm_from_snapshot(
                &snapshot_of(vec![(foreign_genesis.clone(), status)]),
                REALM
            ),
            "an unrelated Genesis cannot activate this Realm"
        );
    }

    let cancelled = snapshot_of(vec![(genesis, SendQueueStatus::Cancelled)]);
    assert!(!durable_mls_genesis_for_realm_from_snapshot(
        &cancelled, REALM
    ));
    assert!(!durable_mls_genesis_for_realm_from_snapshot(
        &committed,
        OTHER_REALM
    ));
}

#[test]
fn mls_candidate_release_requires_a_definitive_negative_authority_answer() {
    let signer = test_signer();
    let mut snapshot = snapshot_of(vec![(mls_commit_event(&signer), SendQueueStatus::Failed)]);
    let item = &mut snapshot.items[0];
    item.last_error = Some("network connection reset".to_owned());
    assert!(!item.is_definitively_rejected());
    for (status, code, expected) in [
        (400, "param_invalid", false),
        (422, "schema_violation", false),
        (400, "operation_selector_required", false),
        (422, "unsupported_operation_version", false),
        (400, "unregistered_failure", false),
        (401, "unauthenticated", false),
        (409, "conflict", false),
        (503, "unavailable", false),
    ] {
        item.last_problem = Some(Box::new(arkret_wire::Problem::new(code, status, "refused")));
        assert_eq!(item.is_definitively_rejected(), expected, "{status} {code}");
    }
    item.last_problem = None;
    item.last_problem = Some(Box::new(
        arkret_wire::Problem::new("failed_precondition", 409, "refused").with_extension(
            "reason_code",
            serde_json::json!(arkret_wire::ReasonCode::GOVERNANCE_BINDING_MISMATCH),
        ),
    ));
    assert!(
        !item.is_definitively_rejected(),
        "a later zero-write request does not exclude an earlier accepted attempt"
    );
    item.last_problem = Some(Box::new(arkret_wire::Problem::new(
        "failed_precondition",
        409,
        "governance_binding_mismatch",
    )));
    assert!(
        !item.is_definitively_rejected(),
        "unstructured error text is insufficient"
    );
    item.last_problem = None;
    item.status = SendQueueStatus::Queued;
    item.last_problem = Some(Box::new(
        arkret_wire::Problem::new("failed_precondition", 409, "refused").with_extension(
            "reason_code",
            serde_json::json!(arkret_wire::ReasonCode::GOVERNANCE_BINDING_MISMATCH),
        ),
    ));
    assert!(!item.is_definitively_rejected());
    item.last_problem = None;
    item.status = SendQueueStatus::Rejected;
    item.submission.state = garth::SubmissionState::Rejected {
        status: arkret_wire::AuthorityRejectionStatus::RetryableUnavailable,
        reason_code: "revision_unavailable".to_owned(),
    };
    assert!(!item.is_definitively_rejected());
    item.submission.state = garth::SubmissionState::Rejected {
        status: arkret_wire::AuthorityRejectionStatus::Rejected,
        reason_code: "forbidden".to_owned(),
    };
    assert!(item.is_definitively_rejected());
}

#[test]
fn accepted_mls_submission_owns_transition_until_private_state_is_installed() {
    let signer = test_signer();
    let commit = mls_commit_event(&signer);
    let snapshot = snapshot_of(vec![(commit, SendQueueStatus::Committed)]);
    assert!(pending_mls_commit_for_realm_from_snapshot(
        &snapshot,
        REALM,
        |_| false
    ));
    assert!(!pending_mls_commit_for_realm_from_snapshot(
        &snapshot,
        REALM,
        |_| true
    ));
    assert!(!pending_mls_commit_for_realm_from_snapshot(
        &snapshot,
        "another-realm",
        |_| false
    ));
}

#[test]
fn mls_genesis_event_lookup_filters_kind_and_realm() {
    let expected =
        arkret_sdk::EventId::new("ak:event:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy").unwrap();
    let events = vec![
        event_with_kind(
            "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            REALM,
            "ak.message.create",
            json!({}),
        ),
        event_with_kind(
            "ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
            OTHER_REALM,
            "ak.mls.genesis",
            json!({}),
        ),
        event_with_kind(expected.as_str(), REALM, "ak.mls.genesis", json!({})),
    ];

    assert_eq!(
        mls_genesis_event_id_from_events(&events, REALM),
        Some(expected)
    );
    assert_eq!(
        mls_genesis_event_id_from_events(
            &events,
            "ak:realm:AfXCJ1DUe3g7MVHuVBpMsl89749WyrXAJP7EvoU9mwBH"
        ),
        None
    );
}

// ─────────────────────── optimistic-row reconciliation ─────────────────────

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn board_create_reopen_distinguishes_live_interrupted_and_frozen_requests() {
    let object =
        arkret_sdk::Space::create_object(realm_id(REALM), "board", "Board1", account_actor());
    let at = arkret_sdk::canonical::format_timestamp_canonical(object.created_at);
    let body = arkret_sdk::SpaceCreatePayload::new(object);
    let intent = serde_json::from_value(json!({
        "kind": "ak.space.create", "scope_ref": {"kind":"realm", "realm_id":REALM},
        "actor_id": account_actor(), "created_at": at, "payload": body,
    }))
    .unwrap();
    let event = author_and_sign(intent, &test_signer());
    let local = crate::operation::uuid_v7();
    let draft = json!({ "kind": "ak.space.create", "actor_id": account_actor().to_string(),
        "local_target_ref": local, "created_at": at, "body": body, "write_state": "queued" });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let mut store = crate::state::LocalStateStore::with_path(&path);
    store.upsert_raw_operation(&local, Some(REALM.into()), draft.clone());
    let empty = garth::SendQueueSnapshot::default();
    let attempt = crate::operation::ActiveWrite::start(
        crate::operation::LocalOperationId::from_holder_key(&local),
    );
    recovery::recover(&mut store, &empty);
    assert_eq!(store.load().raw_operations[0].payload, draft);
    drop(attempt);
    let mut reopened = crate::state::LocalStateStore::with_path(&path);
    recovery::recover(&mut reopened, &empty);
    assert_eq!(
        reopened.load().raw_operations[0].payload["write_state"],
        "interrupted"
    );

    let mut queue = garth::SendQueue::default();
    queue
        .enqueue_with_local_operation(
            event_submission(&event).unwrap(),
            arkret_canonical::Timestamp::now(),
            Some(local.clone()),
        )
        .unwrap();
    let bytes = serde_json::to_vec(&queue.snapshot()).unwrap();
    let mut snapshot: garth::SendQueueSnapshot = serde_json::from_slice(&bytes).unwrap();
    reopened.upsert_raw_operation(&local, Some(REALM.into()), draft.clone());
    recovery::recover(&mut reopened, &snapshot);
    let rows = reopened.load().raw_operations;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payload["event_id"], event.event_id().as_str());
    assert_eq!(rows[0].payload["write_state"], "queued");
    snapshot.items[0].status = SendQueueStatus::Committed;
    snapshot.items[0].submission.state = garth::SubmissionState::Committed {
        status: arkret_wire::AuthorityCommitStatus::Committed,
        commit: Box::new(commit_for(event.event(), 0)),
    };
    recovery::recover(&mut reopened, &snapshot);
    assert_eq!(
        reopened.load().raw_operations[0].payload["write_state"],
        "accepted"
    );

    // Without an exact local binding, a matching timestamp is not a receipt
    // and does not authorize a second create.
    let mut ambiguous = crate::state::LocalStateStore::with_path(dir.path().join("ambiguous.json"));
    ambiguous.upsert_raw_operation(&local, Some(REALM.into()), draft);
    snapshot.items[0].local_operation_id = None;
    recovery::recover(&mut ambiguous, &snapshot);
    assert_eq!(
        ambiguous.load().raw_operations[0].payload["write_state"],
        "unconfirmed"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn reopen_projects_a_frozen_chat_without_a_stamp_and_replays_its_receipt_once() {
    let strand = "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h";
    let event = author_and_sign(message_intent(REALM, strand), &test_signer());
    let owner = "local-message:reload";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chat.json");
    let mut store = crate::state::LocalStateStore::with_path(&path);
    let mut snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Queued)]);
    snapshot.items[0].local_operation_id = Some(owner.to_owned());
    assert_eq!(
        pending_chat_local_operation_ids_from_snapshot(&snapshot, REALM, strand, &store.load()),
        BTreeSet::from([owner.to_owned()])
    );
    recovery::recover(&mut store, &snapshot);
    let mut store = crate::state::LocalStateStore::with_path(&path);
    let projected = store.load();
    assert_eq!(projected.raw_operations.len(), 1);
    assert_eq!(projected.raw_operations[0].operation_id, owner);
    assert_eq!(
        projected.raw_operations[0].payload["event"],
        json!(event.event())
    );
    assert_eq!(projected.raw_operations[0].payload["write_state"], "queued");

    let mut unknown = snapshot.clone();
    unknown.items[0].status = SendQueueStatus::AwaitingConfirmation;
    recovery::recover(&mut store, &unknown);
    assert_eq!(
        store.load().raw_operations[0].payload["write_state"],
        "unconfirmed"
    );
    let messages = crate::views::chat::model::chat_messages_from_local_state_with_sidecar(
        &store.load(),
        None,
        None,
    );
    assert!(messages[0].pending && !messages[0].failed);
    // A queue status alone cannot establish acceptance.
    unknown.items[0].status = SendQueueStatus::Committed;
    recovery::recover(&mut store, &unknown);
    assert_eq!(
        store.load().raw_operations[0].payload["write_state"],
        "unconfirmed"
    );

    let mut settled = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    settled.items[0].local_operation_id = Some(owner.to_owned());
    recovery::recover(&mut store, &settled);
    recovery::recover(&mut store, &settled);
    // Even a late pre-settlement read must not move a committed bubble back to queued.
    recovery::recover(&mut store, &snapshot);
    let reopened = crate::state::LocalStateStore::with_path(&path).load();
    assert_eq!(reopened.raw_operations.len(), 1);
    assert_eq!(reopened.raw_operations[0].operation_id, owner);
    assert_eq!(
        reopened.raw_operations[0].payload["write_state"],
        "committed"
    );
    let timeline = crate::views::chat::model::chat_messages_from_local_state_with_sidecar(
        &reopened, None, None,
    );
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].body, "hello");
    assert!(!timeline[0].pending && !timeline[0].failed);
}

#[test]
fn draft_recovery_respects_every_live_owner_and_never_consumes_an_earlier_refusal() {
    let operation = crate::operation::LocalOperation::new(message_intent(
        REALM,
        "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
    ));
    let owner = operation.local_operation_id().to_string();
    let previous = author_and_sign(operation.intent().clone(), &test_signer());
    let second = crate::operation::LocalOperation::new(operation.intent().clone())
        .with_local_operation_id(operation.local_operation_id().clone());
    let mut snapshot = snapshot_of(vec![(previous.clone(), SendQueueStatus::Rejected)]);
    snapshot.items[0].local_operation_id = Some(owner.clone());
    let mut store = local_state_store("replacement-interrupted");
    store.enqueue_local_projection_command(
        &owner,
        Some(REALM.to_owned()),
        json!({
            "write_state":"submitted", "replaces_event_id":previous.event_id(), "move_id":owner
        }),
    );
    drop(operation);
    recovery::recover(&mut store, &snapshot);
    assert_eq!(
        store.load().raw_operations[0].payload["write_state"],
        "submitted"
    );
    drop(second);
    recovery::recover(&mut store, &snapshot);
    recovery::recover(&mut store, &snapshot);
    let payload = store.load().raw_operations[0].payload.clone();
    assert_eq!(payload["write_state"], "interrupted");
    assert!(payload.get("event_id").is_none());
}

#[test]
fn enqueueing_stamps_the_final_event_identity_on_the_optimistic_row() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let local_operation_id = "0196419b-0000-7000-8000-000000000001";
    let mut store = local_state_store("queued-identity");
    store.upsert_raw_operation(
        local_operation_id,
        None,
        json!({"kind": "ak.message.create", "write_state": "queued"}),
    );

    assert!(record_queued_operation_identity(
        &mut store,
        local_operation_id,
        event.event()
    ));

    let state = store.load();
    let row = state
        .raw_operations
        .iter()
        .find(|row| row.operation_id == local_operation_id)
        .expect("the optimistic row stays addressable by its holder-local id");
    assert_eq!(row.payload["event_id"], event.event_id().as_str());
    assert_eq!(row.payload["write_state"], "queued");
    assert_eq!(
        local_operation_for_event(&state.raw_operations, event.event_id()).as_deref(),
        Some(local_operation_id),
        "the durable queue joins back to the operation through the stamped id"
    );
}

#[test]
fn queued_message_without_a_holder_record_keeps_identity_and_pending_projection() {
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    let local_id = "local-message:queued-without-record";
    let mut store = local_state_store("queued-without-optimistic-record");
    assert!(record_queued_operation_identity(
        &mut store,
        local_id,
        event.event()
    ));
    let state = store.load();
    assert_eq!(
        local_operation_for_event(&state.raw_operations, event.event_id()).as_deref(),
        Some(local_id)
    );
    assert_eq!(
        state.raw_operations[0].payload["event"],
        serde_json::to_value(event.event()).unwrap()
    );
    let projected =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].body, "hello");
    assert!(projected[0].pending);
    let mut seed = projected.clone();
    seed[0].id = local_id.to_owned();
    seed[0].protocol_message_id = None;
    seed[0].local_scope = Some(event.event().scope_ref.clone());
    let folded = crate::views::chat::model::fold_local_state_into_chat_messages_with_sidecar(
        seed.clone(),
        &state,
        None,
        None,
    );
    assert_eq!(
        folded.len(),
        1,
        "the local row and queued Event remain one message"
    );
    assert_eq!(folded[0].id, event.event_id().as_str());
    assert!(
        folded[0].pending,
        "a frozen queued Event is not authority acceptance"
    );
    let snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    assert!(reconcile_settled_outbound_item(
        &mut store,
        &snapshot.items[0]
    ));
    let accepted = crate::views::chat::model::chat_messages_from_local_state_with_sidecar(
        &store.load(),
        None,
        None,
    );
    assert_eq!(accepted.len(), 1);
    assert!(!accepted[0].pending);

    // A reconnect can install the verified stream original while the composer
    // still holds its pre-signing memory-only bubble.
    let original = serde_json::to_value(event.event()).unwrap();
    assert!(store.upsert_raw_operation(
        event.event_id().to_string(),
        Some(REALM.to_owned()),
        original.clone()
    ));
    let mut synced = store.load();
    assert_eq!(synced.raw_operations.len(), 1);
    assert_eq!(synced.raw_operations[0].operation_id, local_id);
    assert_eq!(synced.raw_operations[0].payload, original);
    let replayed = crate::views::chat::model::fold_local_state_into_chat_messages_with_sidecar(
        seed, &synced, None, None,
    );
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].id, event.event_id().as_str());
    assert!(!replayed[0].pending && !replayed[0].failed);
    synced.raw_operations[0].payload["payload"]["content"]["body"] = json!("tampered");
    assert!(bound_chat_message_event(&synced.raw_operations[0]).is_none());
}

#[test]
fn committed_message_without_an_optimistic_record_projects_before_backfill() {
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    let mut store = local_state_store("committed-without-optimistic-row");
    let snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    assert!(reconcile_settled_outbound_item(
        &mut store,
        &snapshot.items[0]
    ));
    assert!(!reconcile_settled_outbound_item(
        &mut store,
        &snapshot.items[0]
    ));
    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    let projected =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].body, "hello");
    assert_eq!(projected[0].id, event.event_id().as_str());
}

#[test]
fn a_memory_only_chat_bubble_joins_the_durable_queue_without_faking_acceptance() {
    let strand = "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h";
    let event = author_and_sign(message_intent(REALM, strand), &test_signer());
    let local_id = "local-message:0196419b-0000-7000-8000-000000000003";
    let mut store = local_state_store("memory-only-queued-message");
    let queued = snapshot_of(vec![(event.clone(), SendQueueStatus::Queued)]);
    assert_eq!(
        pending_chat_local_operation_ids_from_snapshot(&queued, REALM, strand, &store.load()),
        BTreeSet::from([event.event_id().to_string()]),
    );
    assert!(record_queued_operation_identity(
        &mut store,
        local_id,
        event.event()
    ));
    let original_identity = store.load().raw_operations[0].payload.clone();
    assert!(record_queued_operation_identity(
        &mut store,
        local_id,
        event.event()
    ));
    let state = store.load();
    assert_eq!(state.raw_operations[0].payload, original_identity);
    assert_eq!(
        pending_chat_local_operation_ids_from_snapshot(&queued, REALM, strand, &state),
        BTreeSet::from([local_id.to_owned()]),
    );
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(
        state.raw_operations[0].payload["event"],
        serde_json::to_value(event.event()).unwrap()
    );
    let pending =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(pending.len(), 1);
    assert!(
        pending[0].pending,
        "frozen producer bytes alone are never accepted authority"
    );
    let queued_ids = pending_chat_local_operation_ids_from_snapshot(&queued, REALM, strand, &state);
    assert_eq!(queued_ids.len(), 1, "one durable send is counted once");
    let identities = pending_chat_message_identities(&queued_ids, &state);
    assert!(
        identities
            .iter()
            .any(|id| pending[0].matches_id_or_protocol(id)),
        "the timeline's final Event identity must retain its queued indication"
    );
    let mut substituted = state.clone();
    substituted.raw_operations[0].payload["event"]["payload"]["content"]["body"] =
        serde_json::json!("substituted");
    assert!(
        !pending_chat_message_identities(&queued_ids, &substituted)
            .contains(event.event_id().as_str())
    );
    let committed = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    assert!(reconcile_settled_outbound_item(
        &mut store,
        &committed.items[0]
    ));
    let settled = store.load();
    assert!(
        pending_chat_local_operation_ids_from_snapshot(&committed, REALM, strand, &settled)
            .is_empty()
    );
    let projected = crate::views::chat::model::chat_messages_from_local_state_with_sidecar(
        &settled, None, None,
    );
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].body, "hello");
    assert_eq!(settled.raw_operations.len(), 1);
}

#[test]
fn a_committed_item_moves_its_optimistic_row_to_accepted() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let local_operation_id = "0196419b-0000-7000-8000-000000000002";
    let mut store = local_state_store("committed-row");
    store.upsert_raw_operation(
        local_operation_id,
        None,
        json!({"kind": "ak.message.create", "write_state": "queued"}),
    );
    record_queued_operation_identity(&mut store, local_operation_id, event.event());

    let snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    assert!(reconcile_settled_outbound_item(
        &mut store,
        &snapshot.items[0]
    ));

    let state = store.load();
    let row = &state.raw_operations[0];
    assert_eq!(row.operation_id, local_operation_id);
    assert_eq!(row.payload["write_state"], "committed");
    assert_eq!(row.payload["event_id"], event.event_id().as_str());
    assert_eq!(
        row.payload["event"],
        serde_json::to_value(event.event()).unwrap()
    );
    let projected =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].body, "hello");
}

#[test]
fn a_rejected_item_reports_the_station_reason_code_on_its_row() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let local_operation_id = "0196419b-0000-7000-8000-000000000003";
    let mut store = local_state_store("rejected-row");
    record_queued_operation_identity(&mut store, local_operation_id, event.event());

    let mut snapshot = snapshot_of(vec![(event, SendQueueStatus::Queued)]);
    let item = &mut snapshot.items[0];
    item.status = SendQueueStatus::Rejected;
    item.submission.state = garth::SubmissionState::Rejected {
        status: arkret_wire::AuthorityRejectionStatus::Rejected,
        reason_code: "policy_violation".to_owned(),
    };

    assert!(reconcile_settled_outbound_item(&mut store, item));
    let state = store.load();
    assert_eq!(state.raw_operations[0].payload["write_state"], "rejected");
    assert_eq!(state.raw_operations[0].payload["error"], "policy_violation");
    let projected =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(projected.len(), 1);
    assert!(projected[0].failed);
    assert!(!projected[0].pending);
    assert_eq!(projected[0].error.as_deref(), Some("policy_violation"));

    let error = settled_outbound_result(item)
        .expect_err("a Station refusal is an error for the calling write");
    assert!(crate::ephemeral::authority_rejected_for_reason(
        &error,
        "policy_violation"
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn failed_message_refusal_survives_cold_projection_without_reviving_sending() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("refused-message.json");
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    let mut store = crate::state::LocalStateStore::with_path(path.clone());
    let operation = "local-message:refused-before-grant";
    assert!(record_queued_operation_identity(
        &mut store,
        operation,
        event.event()
    ));
    let mut snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Failed)]);
    let item = &mut snapshot.items[0];
    item.last_error = Some("capability_denied".to_owned());
    item.last_problem = Some(Box::new(arkret_wire::Problem::new(
        "capability_denied",
        403,
        "message creation is not granted",
    )));
    let original = item.submission.clone();
    assert!(reconcile_settled_outbound_item(&mut store, item));
    assert_eq!(
        item.submission, original,
        "a holder failure must not invent a Station rejection or change signed bytes"
    );
    store.flush().unwrap();
    drop(store);
    let reopened = crate::state::LocalStateStore::with_path(path);
    let state = reopened.load();
    let projected =
        crate::views::chat::model::chat_messages_from_local_state_with_sidecar(&state, None, None);
    assert_eq!(projected.len(), 1);
    assert!(projected[0].failed);
    assert!(
        !projected[0].pending,
        "a definitive refusal is not an unknown submission outcome"
    );
    assert_eq!(projected[0].error.as_deref(), Some("capability_denied"));
    assert_eq!(
        state.raw_operations[0].payload["event"],
        serde_json::to_value(event.event()).unwrap()
    );
}

#[test]
fn an_unverified_message_outcome_is_not_turned_into_a_refusal() {
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    for status in [
        SendQueueStatus::Queued,
        SendQueueStatus::Forwarding,
        SendQueueStatus::Failed,
    ] {
        let mut store = local_state_store("unknown-message-outcome");
        record_queued_operation_identity(
            &mut store,
            "local-message:unknown-outcome",
            event.event(),
        );
        let mut snapshot = snapshot_of(vec![(event.clone(), status)]);
        snapshot.items[0].last_error = Some("unverified response after submission".into());
        assert!(snapshot.items[0].last_problem.is_none());
        assert!(!reconcile_settled_outbound_item(
            &mut store,
            &snapshot.items[0]
        ));
        let projected = crate::views::chat::model::chat_messages_from_local_state_with_sidecar(
            &store.load(),
            None,
            None,
        );
        assert_eq!(projected.len(), 1);
        assert!(projected[0].pending);
        assert!(!projected[0].failed);
    }
}

#[test]
fn a_committed_item_yields_the_commit_that_covers_exactly_this_event() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);

    let result = settled_outbound_result(&snapshot.items[0]).unwrap();

    assert!(result.is_committed());
    assert_eq!(result.event_id, event.event_id().as_str());
    assert_eq!(result.stream_position(), Some(0));
    assert_eq!(
        result.stream_ref(),
        Some(&arkret_wire::StreamRef::Realm {
            realm_id: realm_id(REALM)
        })
    );
}

#[test]
fn queued_and_forwarding_items_never_report_stream_commit_acceptance() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    for status in [SendQueueStatus::Queued, SendQueueStatus::Forwarding] {
        let snapshot = snapshot_of(vec![(event.clone(), status)]);
        let error = settled_outbound_result(&snapshot.items[0])
            .expect_err("a local pending state must not be reported as accepted");
        assert!(is_durably_queued_error(&error), "{status:?}: {error:#}");
    }
}

// ───────────────────── durable submission state transitions ────────────────

async fn verify_test_publication(
    request: arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
) -> Result<
    arkret_sdk::VerifiedSubmission<
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    >,
    String,
> {
    let signer = test_signer();
    let allowed = [
        account_actor(),
        arkret_sdk::ActorId::account(test_authority()),
    ];
    arkret_sdk::VerifiedSubmission::verify(request, |event| {
        let actor = allowed
            .iter()
            .find(|actor| *actor == event.actual_signer())
            .ok_or_else(|| {
                arkret_sdk::identity::IdentityError::Protocol("unknown fixture producer".into())
            })?;
        signer
            .publication_context(actor)
            .map_err(|error| arkret_sdk::identity::IdentityError::Protocol(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

/// One scripted governance-authority transport.
///
/// It answers exactly one submit per queued Event, so a test can observe the
/// full queued → forwarding → settled transition through the real engine
/// rather than asserting on a hand-written state machine.
#[derive(Clone)]
struct ScriptedAuthority {
    unit_outcome: Option<arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody>,
    expected_unit: Option<arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody>,
    outcome: arkret_wire::AuthoritySubmitResponseBody,
    submits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl garth::AuthorityTransport for ScriptedAuthority {
    async fn submit(
        &self,
        _request: &arkret_sdk::VerifiedSubmission<arkret_wire::AuthoritySubmitRequestBody>,
        _options: &arkret_sdk::http_client::ClientRequestOptions,
    ) -> garth::Result<arkret_wire::AuthoritySubmitResponseBody> {
        self.submits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.outcome.clone())
    }

    async fn submit_self(
        &self,
        request: &arkret_sdk::VerifiedSubmission<
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        >,
        options: &arkret_sdk::http_client::ClientRequestOptions,
    ) -> garth::Result<arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody>
    {
        use arkret_models_kernel::authority_commit::{
            SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
        };
        if let Some(outcome) = &self.unit_outcome {
            assert_eq!(Some(request.wire()), self.expected_unit.as_ref());
            let key = match request.wire() {
                SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
                    unit.idempotency_key.as_uuid().to_string()
                }
                SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                    unit.idempotency_key.as_uuid().to_string()
                }
                _ => panic!("complete unit must reach transport"),
            };
            assert_eq!(options.idempotency_key.as_deref(), Some(key.as_str()));
            self.submits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(outcome.clone());
        }
        let ordinary = match request.wire() {
            SelfAuthoritySubmitRequestBody::Event(value) => {
                assert!(options.idempotency_key.is_none());
                arkret_wire::AuthoritySubmitRequestBody::Event(value.clone())
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => {
                arkret_wire::AuthoritySubmitRequestBody::MlsCommit(value.clone())
            }
            _ => panic!("unexpected atomic unit"),
        };
        self.submit(&request.rebind(ordinary).unwrap(), options)
            .await
            .map(SelfAuthoritySubmitResponseBody::Ordinary)
    }

    async fn scan(
        &self,
        _request: &arkret_wire::StreamScanRequestBody,
    ) -> garth::Result<arkret_wire::StreamScanResponseBody> {
        Err(garth::Error::Protocol("scan is not scripted".to_owned()))
    }

    async fn authority_bundle(
        &self,
        _request: &arkret_wire::RealmAuthorityBundleRequestBody,
    ) -> garth::Result<arkret_wire::RealmAuthorityBundle> {
        Err(garth::Error::Protocol("bundle is not scripted".to_owned()))
    }

    async fn install_handoff(
        &self,
        _request: &arkret_sdk::AuthorityRealmAuthorityHandoffRequestBody,
        _options: &arkret_sdk::http_client::ClientRequestOptions,
    ) -> garth::Result<arkret_wire::RealmAuthorityHandoff> {
        Err(garth::Error::Protocol("handoff is not scripted".to_owned()))
    }

    async fn exact_snapshot(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> garth::Result<arkret_wire::RealmStateSnapshot> {
        Err(garth::Error::Protocol(
            "snapshot read is not scripted".to_owned(),
        ))
    }
}

fn scripted_engine(
    outcome: arkret_wire::AuthoritySubmitResponseBody,
) -> (
    OutboundEngine<garth::MemoryOutboundQueueStore, InksonHostClock>,
    garth::AuthorityClient<ScriptedAuthority>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let submits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
        OutboundEngine::new(garth::MemoryOutboundQueueStore::new(), InksonHostClock),
        garth::AuthorityClient::new(ScriptedAuthority {
            unit_outcome: None,
            expected_unit: None,
            outcome,
            submits: submits.clone(),
        }),
        submits,
    )
}

#[tokio::test]
async fn a_queued_write_reaches_committed_through_the_durable_engine() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let commit = commit_for(event.event(), 4);
    let (engine, authority, submits) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            commit: commit.clone(),
        });

    engine
        .enqueue(event_submission(&event).unwrap())
        .await
        .unwrap();
    let queued = engine.snapshot().await.unwrap();
    assert_eq!(queued.items[0].status, SendQueueStatus::Queued);
    assert!(queued.items[0].commit().is_none());

    let outcome = engine
        .submit_next(
            &authority,
            &arkret_sdk::http_client::ClientRequestOptions::new(),
            verify_test_publication,
        )
        .await
        .unwrap();

    let garth::OutboundEngineOutcome::Committed { item, commit: got } = outcome else {
        panic!("a scripted acceptance must commit the queued Event");
    };
    assert_eq!(item.status, SendQueueStatus::Committed);
    assert_eq!(got.event_ref, *event.event_id());
    assert_eq!(got.stream_position, 4);
    assert_eq!(submits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // A committed item is terminal: the engine never forwards it again.
    assert!(matches!(
        engine
            .submit_next(
                &authority,
                &arkret_sdk::http_client::ClientRequestOptions::new(),
                verify_test_publication
            )
            .await
            .unwrap(),
        garth::OutboundEngineOutcome::Idle
    ));
    assert_eq!(submits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_station_refusal_settles_the_item_with_its_exact_reason_code() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let (engine, authority, _) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code: "mls_activation_required".to_owned(),
        });

    engine
        .enqueue(event_submission(&event).unwrap())
        .await
        .unwrap();
    let outcome = engine
        .submit_next(
            &authority,
            &arkret_sdk::http_client::ClientRequestOptions::new(),
            verify_test_publication,
        )
        .await
        .unwrap();

    let garth::OutboundEngineOutcome::Rejected { item, reason_code } = outcome else {
        panic!("a scripted refusal must settle the queued Event as rejected");
    };
    assert_eq!(reason_code, "mls_activation_required");
    assert_eq!(item.status, SendQueueStatus::Rejected);
    assert_eq!(
        EventSubmissionProgress::from(&*item)
            .rejection_reason_code
            .as_deref(),
        Some("mls_activation_required"),
        "the Station's reason code reaches the caller verbatim"
    );
}

// ─────────────────────────── MLS commit submission ─────────────────────────

fn welcome_delivery(commit_event: &arkret_sdk::Event, nth: u64) -> arkret_wire::MlsWelcomeDelivery {
    arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(1_760_000_000_000 + nth),

        effective_scope: commit_event.scope_ref.clone(),
        commit_event_ref: commit_event.event_id.clone(),
        recipient_actor_id: account_actor(),
        recipient_endpoint: arkret_wire::EndpointId::Device {
            device_id: arkret_wire::DeviceId::new(DEVICE.to_owned()).unwrap(),
        },
        keypackage_claim_ref: arkret_wire::KeypackageClaimId::new_v7_at(1_760_000_000_000 + nth),
        ciphertext_base64url: arkret_wire::Base64UrlString::new("AQID").unwrap(),
        producer_proof: detached_signature(
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        ),
    }
}

const QUEUED_COMMIT_BYTES: &[u8] = b"queued-commit-transport-fixture";

fn mls_commit_event(signer: &crate::event_signer::InksonEventSigner) -> arkret_sdk::AuthoredEvent {
    let base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x22; 32]);
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
        realm_id(REALM),
        Some(base.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let bytes = QUEUED_COMMIT_BYTES;
    let envelope = arkret_sdk::MlsCommitEnvelope {
        group_id: binding.mls_group_id().unwrap(),
        epoch: 1,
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
    let intent: EventIntent = serde_json::from_value(json!({
        "kind": "ak.mls.commit",
        "scope_ref": {"kind": "realm", "realm_id": REALM},
        "actor_id": account_actor(),
        "created_at": "2026-05-19T00:00:00.000Z",
        "payload": payload
    }))
    .unwrap();
    author_and_sign(intent, signer)
}

#[tokio::test]
async fn one_mls_commit_and_its_welcomes_are_a_single_atomic_submission() {
    let signer = test_signer();
    let commit_event = mls_commit_event(&signer);
    let welcomes = vec![
        welcome_delivery(commit_event.event(), 2),
        welcome_delivery(commit_event.event(), 1),
    ];
    let mut sorted = welcomes.clone();
    sorted.sort_by(|left, right| left.welcome_id.cmp(&right.welcome_id));

    let encode_ciphertext = |size| {
        arkret_wire::Base64UrlString::new(arkret_sdk::canonical::base64url_encode(vec![1; size]))
            .unwrap()
    };
    sorted[0].ciphertext_base64url = encode_ciphertext(1024 * 1024);
    let mut request = arkret_wire::MlsCommitSubmission {
        mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
            QUEUED_COMMIT_BYTES,
            QUEUED_COMMIT_BYTES,
        )),
        commit_event: commit_event.event().clone(),
        approval_signatures: None,
        recovery_source: None,
        welcomes: sorted.clone(),
        idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
            1_760_000_000_000,
        ))
        .unwrap(),
    };

    let commit = commit_for(commit_event.event(), 1);
    let (engine, authority, submits) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            commit,
        });
    request.welcomes[0].ciphertext_base64url = encode_ciphertext(1024 * 1024 + 1);
    assert!(
        QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::MlsCommit(
            request.clone()
        ))
        .is_err()
    );
    assert!(engine.snapshot().await.unwrap().items.is_empty());
    assert_eq!(submits.load(std::sync::atomic::Ordering::SeqCst), 0);
    request.welcomes[0] = sorted[0].clone();
    let submission =
        QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::MlsCommit(request)).unwrap();
    assert_eq!(&submission.event_id, commit_event.event_id());
    engine.enqueue(submission).await.unwrap();

    // The frozen queue item still carries every Welcome: nothing delivers
    // them separately, and nothing waits for a recipient acknowledgement.
    let queued = engine.snapshot().await.unwrap();
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(stored) =
        queued.items[0].request()
    else {
        panic!("the MLS lane freezes an MlsCommit submission");
    };
    assert_eq!(stored.welcomes, sorted);

    let outcome = engine
        .submit_next(
            &authority,
            &arkret_sdk::http_client::ClientRequestOptions::new(),
            verify_test_publication,
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        garth::OutboundEngineOutcome::Committed { .. }
    ));
}

#[test]
fn unsorted_welcome_deliveries_are_refused_before_anything_is_queued() {
    let signer = test_signer();
    let commit_event = mls_commit_event(&signer);
    let mut welcomes = vec![
        welcome_delivery(commit_event.event(), 1),
        welcome_delivery(commit_event.event(), 2),
    ];
    welcomes.reverse();

    let error = QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::MlsCommit(
        arkret_wire::MlsCommitSubmission {
            mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
                QUEUED_COMMIT_BYTES,
                QUEUED_COMMIT_BYTES,
            )),
            commit_event: commit_event.event().clone(),
            approval_signatures: None,
            recovery_source: None,
            welcomes,
            idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
                1_760_000_000_000,
            ))
            .unwrap(),
        },
    ))
    .expect_err("Welcome deliveries must be sorted and unique by welcome_id");

    assert!(format!("{error}").contains("sorted"));
}

// ──────────────────────────── replay generation fence ──────────────────────

fn principal_core() -> arkret_sdk::DidCoreId {
    crate::mls_api_helpers::principal_core_id(PRINCIPAL).unwrap()
}

#[test]
fn the_fence_forwards_a_write_signed_by_this_devices_current_method() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );

    assert_eq!(
        generation_decision_for_signer(
            &principal_core(),
            signer.verification_method(),
            event.event()
        ),
        GenerationFenceDecision::Current
    );
}

#[test]
fn a_superseded_signing_method_quarantines_the_queued_write() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let replacement = crate::event_signer::build_ed25519_device_signer([91; 32], PRINCIPAL, DEVICE)
        .verification_method()
        .to_owned();
    let replacement = format!("{replacement}-generation-2");

    assert_eq!(
        generation_decision_for_signer(&principal_core(), &replacement, event.event()),
        GenerationFenceDecision::Quarantine {
            reason: "authoring_generation_superseded".to_owned()
        },
        "a write signed under a replaced device generation must never be forwarded"
    );
}

#[test]
fn a_write_this_device_did_not_author_is_left_to_its_own_principal() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let other_principal =
        arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example".to_owned()).unwrap();

    assert_eq!(
        generation_decision_for_signer(
            &other_principal,
            "did:web:bob.example#device",
            event.event()
        ),
        GenerationFenceDecision::Current
    );
}

#[tokio::test]
async fn a_quarantined_item_is_withdrawn_instead_of_forwarded() {
    let signer = test_signer();
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &signer,
    );
    let (engine, authority, submits) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            commit: commit_for(event.event(), 0),
        });
    engine
        .enqueue(event_submission(&event).unwrap())
        .await
        .unwrap();

    // The host resolves the fence and withdraws the item itself: garth's
    // engine has no fence hook, and a cancelled item is never claimed.
    assert!(engine.cancel(event.event_id().clone()).await.unwrap());

    assert!(matches!(
        engine
            .submit_next(
                &authority,
                &arkret_sdk::http_client::ClientRequestOptions::new(),
                verify_test_publication
            )
            .await
            .unwrap(),
        garth::OutboundEngineOutcome::Idle
    ));
    assert_eq!(
        submits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a quarantined write must never reach the Station"
    );
    assert_eq!(
        engine.snapshot().await.unwrap().items[0].status,
        SendQueueStatus::Cancelled
    );
}

#[tokio::test]
async fn realm_bootstrap_queue_restores_the_whole_unit_and_rejects_partial_receipts() {
    use arkret_models_kernel::authority_commit::{
        AggregateAcceptanceStatus, OrdinaryRealmBootstrapAcceptanceOutcome,
        OrdinaryRealmBootstrapUnitKind, OrdinaryRealmBootstrapUnitSubmission,
        SelfAuthoritySubmitResponseBody,
    };
    let signer = test_signer();
    let mut events = author_event_unit_for_test(
        crate::event_builders::build_realm_bootstrap_steps_for_station(
            crate::test_support::core_id("ak:did_core:web:principal.example"),
            arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            PRINCIPAL,
            "did:web:principal.example",
            "https://principal.example",
            "Queued Realm",
            None,
            "listed",
            "invite",
            "all_history_for_current_members",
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
        signer
            .sign_sdk_event_with_context(
                event,
                crate::event_signer::ProducerProofContext::new()
                    .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
            )
            .unwrap();
    }
    let unit = OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: serde_json::from_value(json!("01904100-0000-7000-8000-000000000002"))
            .unwrap(),
        events: events
            .iter()
            .map(|event| arkret_wire::EventAdmissionSubmission::new(event.event().clone()))
            .collect(),
    };
    let queued = QueuedSubmission::realm_bootstrap(unit.clone()).unwrap();
    let mut queue = garth::SendQueue::default();
    queue
        .enqueue(queued.clone(), arkret_canonical::Timestamp::now())
        .unwrap();
    let frozen = serde_json::to_value(queue.snapshot()).unwrap();
    let restored = garth::SendQueue::from_snapshot(serde_json::from_value(frozen.clone()).unwrap());
    assert_eq!(restored.items()[0].request(), &queued.request);
    assert_eq!(restored.items().len(), 1);
    let outcome = OrdinaryRealmBootstrapAcceptanceOutcome {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        status: AggregateAcceptanceStatus::Committed,
        commits: events
            .iter()
            .enumerate()
            .map(|(position, event)| commit_for(event.event(), position as u64))
            .collect(),
    };
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let authority = garth::AuthorityClient::new(ScriptedAuthority {
        unit_outcome: Some(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
            outcome.clone(),
        )),
        expected_unit: Some(queued.request.clone()),
        outcome: arkret_wire::AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code: "must_not_submit_single_events".to_owned(),
        },
        submits: calls.clone(),
    });
    let engine = OutboundEngine::new(garth::MemoryOutboundQueueStore::new(), InksonHostClock);
    engine
        .enqueue(restored.items()[0].submission.clone())
        .await
        .unwrap();
    let accepted_by_engine = engine
        .submit_next(
            &authority,
            &arkret_sdk::http_client::ClientRequestOptions::new()
                .idempotency_key("unrelated-current-ui-write"),
            verify_test_publication,
        )
        .await
        .unwrap();
    assert!(matches!(
        accepted_by_engine,
        OutboundEngineOutcome::Committed { .. }
    ));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let persisted: garth::SendQueueSnapshot =
        serde_json::from_value(serde_json::to_value(engine.snapshot().await.unwrap()).unwrap())
            .unwrap();
    assert_eq!(persisted.items[0].status, garth::SendQueueStatus::Committed);
    assert!(
        matches!(&persisted.items[0].submission.state, garth::SubmissionState::UnitCommitted { outcome: stored } if **stored == SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(outcome.clone()))
    );
    assert!(matches!(
        engine
            .submit_next(&authority, &Default::default(), verify_test_publication)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    ));
    let mut partial = outcome.clone();
    partial.commits.pop();
    let mut candidate = queued.clone();
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                partial
            ))
            .is_err()
    );
    assert_eq!(candidate.state, garth::SubmissionState::Queued);
    let mut swapped = outcome.clone();
    swapped.commits.swap(1, 2);
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                swapped
            ))
            .is_err()
    );
    let mut wrong_realm = outcome.clone();
    for commit in &mut wrong_realm.commits {
        commit.stream_ref = arkret_sdk::StreamRef::Realm {
            realm_id: realm_id(OTHER_REALM),
        };
        commit.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm_id(OTHER_REALM),
        };
    }
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                wrong_realm
            ))
            .is_err()
    );
    candidate
        .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
            outcome.clone(),
        ))
        .unwrap();
    let accepted: QueuedSubmission =
        serde_json::from_value(serde_json::to_value(&candidate).unwrap()).unwrap();
    assert_eq!(accepted.state, candidate.state);
    let mut duplicate = outcome;
    duplicate.status = AggregateAcceptanceStatus::Duplicate;
    candidate
        .apply_self_outcome(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
            duplicate,
        ))
        .unwrap();
    assert_eq!(candidate.request, queued.request);
    let mut corrupt = frozen;
    corrupt["items"][0]["submission"]["event_id"] = json!(events[1].event_id());
    assert!(serde_json::from_value::<garth::SendQueueSnapshot>(corrupt).is_err());
}

#[tokio::test]
async fn direct_founding_queue_restores_all_events_and_binds_every_receipt() {
    use arkret_models_kernel::authority_commit::{
        AggregateAcceptanceStatus, DirectConversationFoundingAcceptanceOutcome,
        DirectConversationFoundingUnitKind, DirectConversationFoundingUnitSubmission,
        SelfAuthoritySubmitResponseBody,
    };
    let evidence = arkret_sdk::DirectConversationFoundingAuthorityEvidence::ControllerAgent {
        agent_provision_ref: arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [11; 32],
        ),
        controller_binding_digest: arkret_sdk::Hash::new(format!("sha256:{}", "22".repeat(32)))
            .unwrap(),
    };
    let signer = test_signer();
    let mut events = author_event_unit_for_test(
        crate::event_builders::build_direct_conversation_founding_steps(
            &test_authority(),
            &crate::test_support::authority_at_station(
                "ak:did_core:web:bob.example",
                crate::test_support::SERVER_STATION_ID,
            ),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:did.web.example").unwrap(),
            &evidence,
        )
        .unwrap(),
    )
    .unwrap();
    // Only the genesis carries the branch-selecting founding ref; no unit
    // Event names another (contact-and-direct-conversation.md 6.1).
    assert_eq!(
        events[0]
            .event()
            .semantic_refs
            .iter()
            .map(|reference| reference.role.as_str())
            .collect::<Vec<_>>(),
        vec!["direct_conversation_agent_provision"]
    );
    assert!(
        events[1..]
            .iter()
            .all(|event| event.event().semantic_refs.is_empty())
    );
    for event in &mut events {
        signer
            .sign_sdk_event_with_context(
                event,
                crate::event_signer::ProducerProofContext::new()
                    .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
            )
            .unwrap();
    }
    let unit = DirectConversationFoundingUnitSubmission {
        unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
        idempotency_key: serde_json::from_value(json!("01904100-0000-7000-8000-000000000002"))
            .unwrap(),
        events: events
            .iter()
            .map(|event| arkret_wire::EventAdmissionSubmission::new(event.event().clone()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    };
    let queued = QueuedSubmission::direct_conversation_founding(unit).unwrap();
    let mut queue = garth::SendQueue::default();
    queue
        .enqueue(queued.clone(), arkret_canonical::Timestamp::now())
        .unwrap();
    let restored = garth::SendQueue::from_snapshot(
        serde_json::from_value(serde_json::to_value(queue.snapshot()).unwrap()).unwrap(),
    );
    assert_eq!(restored.items().len(), 1);
    assert_eq!(restored.items()[0].request(), &queued.request);
    // The creator selector and all four original Events survive the same
    // durable cut before any authority response or epoch-zero randomness.
    let intent =
        creator_intent_for_submission(&queued, arkret_sdk::DeviceId::new(DEVICE).unwrap()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let queue_path = directory.path().join("direct-founding.json");
    let vault = InksonOutboundStore::for_test_path(queue_path.clone());
    vault
        .freeze_creator_intent(intent.clone(), queued.clone())
        .await
        .unwrap();
    drop(vault);
    let reopened = InksonOutboundStore::for_test_path(queue_path);
    let record = reopened
        .creator_record(intent.owner_actor_id(), intent.effective_scope())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.intent(), &intent);
    assert!(record.accepted_create().is_none());
    assert!(record.epoch_zero().is_none());
    let outcome = DirectConversationFoundingAcceptanceOutcome {
        unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
        status: AggregateAcceptanceStatus::Committed,
        commits: std::array::from_fn(|i| commit_for(events[i].event(), i as u64)),
    };
    let mut candidate = queued.clone();
    let mut wrong_event = outcome.clone();
    wrong_event.commits[2].event_ref = events[1].event_id().clone();
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                wrong_event
            ))
            .is_err()
    );
    let mut wrong_realm = outcome.clone();
    for commit in &mut wrong_realm.commits {
        commit.stream_ref = arkret_sdk::StreamRef::Realm {
            realm_id: realm_id(OTHER_REALM),
        };
        commit.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm_id(OTHER_REALM),
        };
    }
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                wrong_realm
            ))
            .is_err()
    );
    let mut reordered = outcome.clone();
    reordered.commits.swap(1, 2);
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                reordered
            ))
            .is_err()
    );
    assert_eq!(candidate.state, garth::SubmissionState::Queued);
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let authority = garth::AuthorityClient::new(ScriptedAuthority {
        unit_outcome: Some(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
            outcome.clone(),
        )),
        expected_unit: Some(queued.request.clone()),
        outcome: arkret_wire::AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code: "must_not_submit_single_events".to_owned(),
        },
        submits: calls.clone(),
    });
    let engine = OutboundEngine::new(reopened, InksonHostClock);
    let persisted_original = engine.snapshot().await.unwrap();
    assert_eq!(persisted_original.items.len(), 1);
    assert_eq!(persisted_original.items[0].request(), &queued.request);
    assert!(matches!(
        engine
            .submit_next(
                &authority,
                &arkret_sdk::http_client::ClientRequestOptions::new()
                    .idempotency_key("new-ui-write"),
                verify_test_publication
            )
            .await
            .unwrap(),
        OutboundEngineOutcome::Committed { .. }
    ));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let accepted: garth::SendQueueSnapshot =
        serde_json::from_value(serde_json::to_value(engine.snapshot().await.unwrap()).unwrap())
            .unwrap();
    assert!(matches!(&accepted.items[0].submission.state,
        garth::SubmissionState::UnitCommitted { outcome: stored }
            if **stored == SelfAuthoritySubmitResponseBody::DirectConversationFounding(outcome.clone())));
    assert!(matches!(
        engine
            .submit_next(&authority, &Default::default(), verify_test_publication)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    ));
    let frozen_key = queued.request.http_idempotency_key().unwrap();
    let body = serde_json::to_value(queued.request.http_body()).unwrap();
    assert!(body.get("idempotency_key").is_none());
    assert_eq!(body["events"].as_array().unwrap().len(), 4);
    assert_eq!(
        record
            .intent()
            .signed_scope_create_unit()
            .http_idempotency_key(),
        Some(frozen_key)
    );
    let mut changed = outcome.clone();
    changed.status = AggregateAcceptanceStatus::Duplicate;
    changed.commits[3].committed_at += jiff::SignedDuration::from_secs(1);
    candidate
        .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
            outcome.clone(),
        ))
        .unwrap();
    let first = candidate.state.clone();
    assert!(
        candidate
            .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                changed
            ))
            .is_err()
    );
    assert_eq!(candidate.state, first);
    let mut duplicate = outcome;
    duplicate.status = AggregateAcceptanceStatus::Duplicate;
    candidate
        .apply_self_outcome(SelfAuthoritySubmitResponseBody::DirectConversationFounding(
            duplicate,
        ))
        .unwrap();
    assert_eq!(candidate.request, queued.request);
}

#[test]
fn message_seam_rejects_a_proof_callback_that_changes_the_body() {
    let mut event = message_intent(
        REALM,
        "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
    )
    .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
    .unwrap();
    let original = event.event().clone();
    let signer = test_signer();
    let result = sign_finalized_event(&mut event, |unsigned| {
        let mut rewritten = unsigned.event().clone();
        rewritten.payload.insert(
            "content".to_owned(),
            json!({"kind":"ak.content.text","body":"changed"}),
        );
        *unsigned = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
            rewritten,
            unsigned.digest_suite(),
        )?;
        signer
            .sign_sdk_event_with_context(unsigned, crate::event_signer::ProducerProofContext::new())
            .map_err(anyhow::Error::from)
    });
    assert!(result.is_err());
    assert_eq!(event.event(), &original);
}

#[test]
fn exact_message_retry_rejects_changed_proof_even_with_the_same_event_id() {
    let intent = message_intent(
        REALM,
        "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
    );
    let first = author_and_sign(intent.clone(), &test_signer());
    let mut second = intent
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    test_signer()
        .sign_sdk_event_with_context_at(
            &mut second,
            crate::event_signer::ProducerProofContext::new(),
            "2026-05-20T00:00:00.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(first.event_id(), second.event_id());
    let frozen = event_submission(&first).unwrap();
    assert!(ensure_exact_queued_request(&frozen, &frozen).is_ok());
    assert!(ensure_exact_queued_request(&frozen, &event_submission(&second).unwrap()).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn retryable_authority_answer_is_durable_and_really_resubmits_after_restart() {
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    let frozen = event_submission(&event).unwrap();
    let expected = arkret_sdk::canonical::canonical_json_bytes(&frozen.request).unwrap();
    let directory = std::env::temp_dir().join(format!(
        "inkson-message-retry-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let store = InksonOutboundStore::for_test_path(directory.join("standard.json"));
    let engine = OutboundEngine::new(store.clone(), InksonHostClock);
    engine.enqueue(frozen).await.unwrap();
    let (unused, refusing, refused_calls) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::RetryableUnavailable,
            reason_code: "backend_unavailable".to_owned(),
        });
    drop(unused);
    let rejected = engine
        .submit_next(
            &refusing,
            &arkret_sdk::http_client::ClientRequestOptions::new(),
            verify_test_publication,
        )
        .await
        .unwrap();
    let OutboundEngineOutcome::Retry { item, delay } = rejected else {
        panic!("expected a nonterminal retry")
    };
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert!(is_retryable_authority_item(&item));
    assert!(item.settled_at.is_none());
    assert_eq!(refused_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Re-open the adapter to exercise the actual restart/durable queue path.
    drop(engine);
    drop(store);
    let resumed = OutboundEngine::new(
        InksonOutboundStore::for_test_path(directory.join("standard.json")),
        InksonHostClock,
    );
    let snapshot = resumed.snapshot().await.unwrap();
    assert_eq!(snapshot.items[0].status, SendQueueStatus::Queued);
    assert_eq!(snapshot.items[0].submission.state, item.submission.state);
    assert_eq!(
        arkret_sdk::canonical::canonical_json_bytes(&snapshot.items[0].submission.request).unwrap(),
        expected
    );
    let commit = commit_for(event.event(), 0);
    let (unused, accepting, accepted_calls) =
        scripted_engine(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            commit,
        });
    drop(unused);
    crate::runtime_helpers::sleep_for(delay.saturating_add(Duration::from_millis(25))).await;
    assert!(matches!(
        resumed
            .submit_next(
                &accepting,
                &arkret_sdk::http_client::ClientRequestOptions::new(),
                verify_test_publication
            )
            .await
            .unwrap(),
        OutboundEngineOutcome::Committed { .. }
    ));
    assert_eq!(accepted_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(resumed.snapshot().await.unwrap().items[0].attempts, 2);
    drop(resumed);
    let fixture_root = directory.canonicalize().unwrap();
    let temporary_root = std::env::temp_dir().canonicalize().unwrap();
    assert_eq!(fixture_root.parent(), Some(temporary_root.as_path()));
    assert!(
        fixture_root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("inkson-message-retry-")
    );
    let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match std::fs::remove_dir_all(&fixture_root) {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error)
                if cfg!(windows)
                    && error.raw_os_error() == Some(32)
                    && std::time::Instant::now() < cleanup_deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!(
                "remove owned retry fixture {}: {error}",
                fixture_root.display()
            ),
        }
    }
    assert!(!fixture_root.exists());
}

pub(crate) fn queue_message_operation_for_test(operation: &LocalOperation) -> QueuedSubmission {
    let expected = operation.payload().clone();
    let mut event = operation
        .intent()
        .clone()
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    let mut sign_count = 0;
    sign_finalized_event(&mut event, |unsigned| {
        sign_count += 1;
        test_signer()
            .sign_sdk_event_with_context(unsigned, crate::event_signer::ProducerProofContext::new())
            .map_err(anyhow::Error::from)
    })
    .unwrap();
    assert_eq!(sign_count, 1);
    assert_eq!(event.payload, expected);
    let queued = event_submission(&event).unwrap();
    let bytes = arkret_sdk::canonical::canonical_json_bytes(&queued.request).unwrap();
    let mut queue = garth::SendQueue::default();
    queue
        .enqueue(queued.clone(), arkret_canonical::Timestamp::now())
        .unwrap();
    let restored: garth::SendQueueSnapshot =
        serde_json::from_slice(&serde_json::to_vec(&queue.snapshot()).unwrap()).unwrap();
    assert_eq!(
        arkret_sdk::canonical::canonical_json_bytes(&restored.items[0].submission.request).unwrap(),
        bytes
    );
    assert_eq!(restored.items[0].status, SendQueueStatus::Queued);
    queued
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn founding_default_strand_waits_for_verified_governance_on_the_exact_realm() {
    check_founding_projection_wait(true).await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn founding_epoch_zero_waits_for_verified_governance_on_the_exact_realm() {
    check_founding_projection_wait(false).await;
}

#[cfg(not(target_arch = "wasm32"))]
async fn check_founding_projection_wait(holding_writer: bool) {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut local = local_state_store("founding-current");
    local.promote_accepted_context_for_test(&arkret_sdk::Did::new(PRINCIPAL).unwrap());
    let authority = local.active_authority().unwrap();
    local.set_current_reset_required(false);
    local
        .install_current_product_view(
            crate::current_projection::RealmCurrentView::new(REALM, vec![], false).unwrap(),
        )
        .unwrap();
    assert!(local.realm_projection_is_invalid(REALM));
    let state = std::sync::Arc::new(std::sync::Mutex::new(local));
    let read = state.clone();
    let write = state.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write.lock().unwrap()),
    );
    let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:1/".parse().unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    let submitter = EventSubmitter::new(http)
        .with_authority(authority)
        .with_state_store(handle)
        .for_founding_realm(realm_id(REALM));
    let realm = realm_id(REALM);
    let waiting = async {
        if holding_writer {
            let mut writer = OutboundWriter::acquire().await;
            submitter
                .wait_for_founding_projection(&realm, &mut writer)
                .await
        } else {
            submitter.wait_for_founding_current(&realm, None).await
        }
    };
    tokio::pin!(waiting);
    let publish = |realm| {
        let mut entries = Vec::new();
        crate::test_support::complete_realm_baseline(
            &mut entries,
            arkret_sdk::RealmPurpose::Collaboration,
        );
        crate::test_support::install_current_entries(&mut state.lock().unwrap(), realm, entries);
    };
    tokio::select! {
        result = &mut waiting => panic!("empty current authorized founding: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    publish(OTHER_REALM);
    tokio::select! {
        result = &mut waiting => panic!("another Realm authorized founding: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    publish(REALM);
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn application_authoring_waits_for_detail_even_with_a_complete_durable_cut() {
    let directory = tempfile::tempdir().unwrap();
    let mut local = crate::state::LocalStateStore::with_path(directory.path().join("state.json"));
    local.promote_accepted_context_for_test(&arkret_sdk::Did::new(PRINCIPAL).unwrap());
    let authority = local.active_authority().unwrap();
    local
        .save_sync_demand_filter(Some(arkret_sdk::sync::AccountFilter {
            realm_ids: Some(vec![realm_id(REALM)]),
            ..Default::default()
        }))
        .unwrap();
    let heads = json!([{
        "stream_ref": {"kind": "realm", "realm_id": REALM},
        "stream_position": 1,
        "commit_id": "ak:stream_commit:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq"
    }]);
    let frame: arkret_sdk::sync::AccountSubscribeFrame = serde_json::from_value(json!({
        "kind": "delta", "cursor": "ak:cursor:YQ", "realms_page": {REALM: {
            "current": {"realm_id": REALM, "governance_generation": "1", "stream_heads": heads, "entries": []},
            "baseline": {
                "snapshot_cursor": "ak:cursor:cw", "cut_revision": 1,
                "coverage": {"realm_id": REALM, "stream_heads": heads, "complete_for_authorized_streams": true},
                "complete": true
            }
        }}
    })).unwrap();
    let index = crate::state::CurrentIndex::open(&authority, 0, local.current_index_location())
        .await
        .unwrap();
    let mut stage = index.stage_frame(0, &frame).await.unwrap();
    stage.arm_account_commit();
    local
        .verified_projection_transaction(|store| {
            store.set_current_generation(stage.generation());
            Ok(())
        })
        .unwrap();
    local.begin_durable_flush().unwrap().wait().await.unwrap();
    stage.finish();
    assert!(index.read_complete_cut(REALM).await.unwrap().is_some());
    assert!(local.realm_detail_invalidated(REALM));
    let state = std::sync::Arc::new(std::sync::Mutex::new(local));
    let read = state.clone();
    let write = state.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write.lock().unwrap()),
    );
    let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:1/".parse().unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    let submitter = EventSubmitter::new(http)
        .with_authority(authority)
        .with_state_store(handle);
    let intent = message_intent(
        REALM,
        "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
    );
    let waiting = submitter.await_application_current(&intent);
    tokio::pin!(waiting);
    tokio::select! {
        outcome = &mut waiting => panic!("durable cut bypassed the invalidated detail: {outcome:?}"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    {
        let mut state = state.lock().unwrap();
        let accepted = state.prepare_account_demand_frame(&frame).unwrap();
        state.finish_account_demand_frame(&accepted).unwrap();
        assert!(!state.realm_detail_invalidated(REALM));
    }
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn retry_backoff_releases_the_writer_for_another_send() {
    let mut writer = OutboundWriter::acquire().await;
    tokio::select! {
        biased;
        _ = writer.wait_for_retry(Duration::from_secs(60)) => panic!("waited for a different Event's retry"),
        result = tokio::time::timeout(Duration::from_secs(3), outbound_submit_lock(OutboundLane::Standard).lock()) => {
            drop(result.expect("a second writer must acquire during the first writer's backoff"));
        }
    }
}

#[tokio::test]
async fn mls_recovery_does_not_occupy_the_standard_writer() {
    let _mls = OutboundWriter::for_lane(OutboundLane::MlsCommit).await;
    tokio::time::timeout(Duration::from_secs(3), OutboundWriter::acquire())
        .await
        .expect("an ordinary send must progress during MLS recovery");
}

#[tokio::test]
async fn ordinary_message_is_durable_while_the_network_writer_is_busy() {
    let directory = tempfile::tempdir().unwrap();
    let state_path = directory.path().join("state.json");
    let state = std::sync::Arc::new(std::sync::Mutex::new(
        crate::state::LocalStateStore::with_path(state_path.clone()),
    ));
    let read = state.clone();
    let write_state = state.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write_state.lock().unwrap()),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let http = arkret_sdk::http_client::Client::builder(
        format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap(),
    )
    .allow_insecure_localhost()
    .build()
    .unwrap();
    let submitter = EventSubmitter::new(http)
        .with_authority(test_authority())
        .with_state_store(handle);
    let event = author_and_sign(
        message_intent(
            REALM,
            "ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
        ),
        &test_signer(),
    );
    let submission = event_submission(&event).unwrap();
    let expected = arkret_sdk::canonical::canonical_json_bytes(&submission.request).unwrap();
    let queue_path = directory.path().join("standard.json");
    let outbound = OutboundEngine::new(
        InksonOutboundStore::for_test_path(queue_path.clone()),
        InksonHostClock,
    );
    let write = QueuedWrite {
        lane: OutboundLane::Standard,
        submission,
        local_operation_id: "offline-message".to_owned(),
        post_accept: PostAccept::None,
        retry_scope: InteractiveRetryScope::Ordinary,
    };
    let _busy_network_writer = outbound_submit_lock(OutboundLane::Standard).lock().await;
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            submitter.persist_queued_write(&write, &outbound),
        )
        .await
        .expect("durable enqueue must not wait for the network writer")
        .unwrap()
        .is_none()
    );
    assert!(
        submitter
            .persist_queued_write(&write, &outbound)
            .await
            .unwrap()
            .is_none()
    );
    drop(outbound);
    let resumed = OutboundEngine::new(
        InksonOutboundStore::for_test_path(queue_path),
        InksonHostClock,
    );
    let snapshot = resumed.snapshot().await.unwrap();
    assert_eq!(snapshot.items.len(), 1);
    assert_eq!(snapshot.items[0].status, SendQueueStatus::Queued);
    assert_eq!(snapshot.items[0].attempts, 0);
    assert_eq!(
        arkret_sdk::canonical::canonical_json_bytes(&snapshot.items[0].submission.request).unwrap(),
        expected,
    );
    let restored_state = crate::state::LocalStateStore::with_path(state_path);
    assert_eq!(
        local_operation_for_event(
            &restored_state.load().raw_operations,
            &event.event().event_id
        ),
        Some("offline-message".to_owned()),
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn blocklist_unknown_freshness_withholds_privacy_signals_before_transport() {
    let directory = tempfile::tempdir().unwrap();
    let store = crate::state::LocalStateStore::with_path(directory.path().join("state.json"));
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let read = shared.clone();
    let write = shared.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write.lock().unwrap()),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let http = arkret_sdk::http_client::Client::builder(
        format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap(),
    )
    .allow_insecure_localhost()
    .build()
    .unwrap();
    let submitter = EventSubmitter::new(http);
    let authority = test_authority();
    let device = crate::test_support::device_id("ak:device:0196419b-0000-7000-8000-000000000001");
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let strand =
        arkret_sdk::StrandId::new("ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h")
            .unwrap();
    let material = crate::signal::SignalKeyMaterial {
        group_state_ref: "unreached".to_owned(),
        epoch: 0,
        aead_profile: "unreached".to_owned(),
    };
    for payload in [
        crate::signal::SignalPayload::Presence {
            state: "online".to_owned(),
            status_message: None,
            last_active_at: None,
        },
        crate::signal::SignalPayload::ReadReceipt {
            strand_id: strand.clone(),
            event_id: arkret_sdk::EventId::new(
                "ak:event:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy",
            )
            .unwrap(),
        },
        crate::signal::SignalPayload::Typing {
            target_ref:
                arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
                    strand_id: strand,
                },
            typing: true,
        },
    ] {
        let before = shared.lock().unwrap().load();
        let error = submitter
            .send_scope_signal(
                scope.clone(),
                &authority,
                &device,
                &material,
                &payload,
                &handle,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("blocklist freshness is unknown"));
        assert_eq!(
            shared.lock().unwrap().load(),
            before,
            "refusal must not allocate a nonce or change retained state"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "privacy refusal must precede every HTTP lookup"
        );
    }
}

#[test]
fn unresolved_consent_replacement_blocks_reauthoring_only_for_its_exact_peer() {
    let signer = test_signer();
    let authority = account_actor().as_account_id().unwrap().clone();
    let peer = arkret_sdk::ConsentPeer::Actor {
        actor_id: arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
            "ak:did_core:web:consent-peer.example",
            "ak:did_core:web:peer-station.example",
        )),
    };
    let other_station_peer = arkret_sdk::ConsentPeer::Actor {
        actor_id: arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
            "ak:did_core:web:consent-peer.example",
            "ak:did_core:web:other-station.example",
        )),
    };
    let intent: EventIntent = serde_json::from_value(json!({
        "kind": "ak.consent.replace",
        "scope_ref": {"kind": "realm", "realm_id": REALM},
        "actor_id": account_actor(),
        "authorization_ref": arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [91; 32]),
        "created_at": "2026-05-19T00:00:00.000Z",
        "payload": {"peer":peer, "expected_commit_id":null, "permissions":[]}
    })).unwrap();
    let event = author_and_sign(intent, &signer);
    for status in [
        SendQueueStatus::Queued,
        SendQueueStatus::Forwarding,
        SendQueueStatus::Failed,
        SendQueueStatus::Cancelled,
        SendQueueStatus::Rejected,
    ] {
        let snapshot = snapshot_of(vec![(event.clone(), status)]);
        assert_eq!(
            pending_consent_replacement_from_snapshot(&snapshot, &authority, &peer).unwrap(),
            Some(event.event_id().clone())
        );
        assert_eq!(
            pending_consent_replacement_from_snapshot(&snapshot, &authority, &other_station_peer)
                .unwrap(),
            None
        );
    }
    let snapshot = snapshot_of(vec![(event.clone(), SendQueueStatus::Queued)]);
    let reopened: garth::SendQueueSnapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert_eq!(
        pending_consent_replacement_from_snapshot(&reopened, &authority, &peer).unwrap(),
        Some(event.event_id().clone())
    );
    let committed = snapshot_of(vec![(event.clone(), SendQueueStatus::Committed)]);
    assert_eq!(
        pending_consent_replacement_from_snapshot(&committed, &authority, &peer).unwrap(),
        None
    );
    for status in [SendQueueStatus::Failed, SendQueueStatus::Cancelled] {
        let original = event_submission(&event).unwrap();
        let snapshot = snapshot_of(vec![(event.clone(), status)]);
        let reopened: garth::SendQueueSnapshot =
            serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let mut queue = garth::SendQueue::from_snapshot(reopened);
        let frozen_bytes = arkret_sdk::canonical::canonical_json_bytes(
            &queue.get(event.event_id()).unwrap().submission.request,
        )
        .unwrap();
        assert!(
            requeue_original_consent(
                &mut queue,
                &authority,
                &peer,
                &original,
                arkret_canonical::Timestamp::now(),
                || Ok(())
            )
            .unwrap()
        );
        let resumed = queue.get(event.event_id()).unwrap();
        assert_eq!(resumed.status, SendQueueStatus::Queued);
        assert_eq!(resumed.event_id(), event.event_id());
        assert_eq!(
            arkret_sdk::canonical::canonical_json_bytes(&resumed.submission.request).unwrap(),
            frozen_bytes
        );
        assert_eq!(resumed.submission, original);
    }
    let original = event_submission(&event).unwrap();
    let mut queue = garth::SendQueue::from_snapshot(snapshot_of(vec![(
        event.clone(),
        SendQueueStatus::Failed,
    )]));
    let unchanged = queue.snapshot();
    assert!(
        requeue_original_consent(
            &mut queue,
            &authority,
            &other_station_peer,
            &original,
            arkret_canonical::Timestamp::now(),
            || Ok(())
        )
        .is_err()
    );
    let other_account = crate::test_support::authority_at_station(
        PRINCIPAL_CORE,
        "ak:did_core:web:other-account-station.example",
    );
    assert!(
        requeue_original_consent(
            &mut queue,
            &other_account,
            &peer,
            &original,
            arkret_canonical::Timestamp::now(),
            || Ok(())
        )
        .is_err()
    );
    let checks = std::cell::Cell::new(0);
    assert!(
        requeue_original_consent(
            &mut queue,
            &authority,
            &peer,
            &original,
            arkret_canonical::Timestamp::now(),
            || {
                checks.set(checks.get() + 1);
                anyhow::ensure!(
                    checks.get() == 1,
                    "session generation changed while recovering original"
                );
                Ok(())
            }
        )
        .is_err()
    );
    assert_eq!(
        queue.snapshot(),
        unchanged,
        "peer/account/session mismatch mutated the frozen queue"
    );
    let mut rejected = snapshot_of(vec![(event, SendQueueStatus::Rejected)]);
    rejected.items[0].submission.state = garth::SubmissionState::Rejected {
        status: arkret_wire::AuthorityRejectionStatus::Rejected,
        reason_code: "cas_conflict".to_owned(),
    };
    assert_eq!(
        pending_consent_replacement_from_snapshot(&rejected, &authority, &peer).unwrap(),
        None
    );
}
