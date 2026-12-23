//! Cryptographically verified committed Event fixtures shared by unit and integration tests.

use arkret_identity::{
    RealmAuthorityFreshness, RealmAuthorityKeyMap, verify_realm_authority_bundle,
};
use arkret_sdk::{
    ActorId, Base64UrlString, CommitStreamHead, CommittedEventFullView, DetachedObjectSignature,
    DetachedSignatureContext, Did, DidCoreId, DidUrl, EventKind, RealmAuthorityBundle,
    RealmAuthorityCurrentAssertion, RealmId, ScopeRef, StreamCommit, StreamCommitAuthorityRef,
    StreamCommitId, StreamRef,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

const STATION: &str = "did:web:station.example";
const NONCE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn time(seconds: i64) -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_parts(1_800_000_000 + seconds, 0).unwrap()
}

/// Fixture timeline: `1_800_000_000 + seconds`.
pub(crate) fn fixture_time(seconds: i64) -> arkret_canonical::Timestamp {
    time(seconds)
}

/// The governing did:web Station that signs a fixture's Commits, bundle and
/// Snapshots for current-key tests.
pub(crate) struct FixtureStation {
    method: DidUrl,
    service_id: DidCoreId,
    route: arkret_wire::AuthenticatedServiceResolution,
    key: SigningKey,
}

impl FixtureStation {
    pub(crate) fn did_web() -> Self {
        let key = SigningKey::from_bytes(&[0x71; 32]);
        let method = DidUrl::new(format!("{STATION}#realm-authority")).unwrap();
        let key_multibase = arkret_sdk::canonical::ed25519_pubkey_to_did_key_multibase(
            key.verifying_key().as_bytes(),
        );
        let document: arkret_models_identity::W3cDidDocument = serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/did/v1"], "id": STATION,
            "verificationMethod": [{"id":method, "controller":STATION,
                "type":"Multikey", "publicKeyMultibase":key_multibase}],
            "authentication":[method], "assertionMethod":[method],
            "service":[{"id":format!("{STATION}#station"), "type":"ArkretService",
                "serviceEndpoint":"https://station.example/", "service_kind":"station"}]
        }))
        .unwrap();
        let service_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let route = arkret_identity::build_authenticated_did_web_service_resolution(
            service_id.clone(),
            "station".to_owned(),
            document,
            time(100),
        )
        .unwrap();
        Self {
            method,
            service_id,
            route,
            key,
        }
    }

    pub(crate) fn service_id(&self) -> &DidCoreId {
        &self.service_id
    }

    fn pending_signature(&self) -> DetachedObjectSignature {
        // Replaced by the real signature once all unsigned fields are frozen.
        DetachedObjectSignature {
            verification_method: self.method.clone(),
            created_at: time(50),
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        }
    }

    pub(crate) fn seal_commit(&self, mut commit: StreamCommit) -> StreamCommit {
        let identity =
            arkret_sdk::canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"])
                .unwrap();
        commit.commit_id = StreamCommitId::from_digest(arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(&identity).unwrap(),
        ));
        let unsigned =
            arkret_sdk::canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
        commit.signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            self.method.clone(),
            time(50),
            &self.key,
        )
        .unwrap();
        commit
    }

    /// Re-issue a fixture bundle and its current assertion at `issued_at`
    /// for a caller's fresh authority nonce, as the governing Station
    /// answers each request.
    pub(crate) fn reassert_for_nonce(
        &self,
        bundle: &mut RealmAuthorityBundle,
        nonce: Base64UrlString,
        issued_at: arkret_canonical::Timestamp,
    ) {
        bundle.current_assertion.nonce = nonce;
        bundle.current_assertion.expires_at = fixture_expiry(
            issued_at,
            arkret_wire::ProtocolTimeToleranceScenario::RealmCurrentAssertion,
        );
        let unsigned = arkret_sdk::canonical::canonical::unsigned_value(
            &bundle.current_assertion,
            &["signature"],
        )
        .unwrap();
        bundle.current_assertion.signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            self.method.clone(),
            issued_at,
            &self.key,
        )
        .unwrap();
    }

    /// Re-address and sign a Snapshot at its own `created_at`.
    pub(crate) fn sign_snapshot(&self, snapshot: &mut arkret_sdk::RealmStateSnapshot) {
        snapshot.current_state_entries.retain(|entry| {
            !matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::MessageRevision { .. },
                    ..
                }
            )
        });
        snapshot.current_state_entries.sort_by_key(|row| {
            let arkret_wire::CurrentState::Value { selector, .. } = row;
            let selector = serde_json::to_value(selector).unwrap();
            let kind = selector["kind"].as_str().unwrap();
            (
                kind.starts_with("realm_actor_"),
                kind.to_owned(),
                arkret_sdk::canonical::canonical_json_bytes(&selector).unwrap(),
            )
        });
        let mut identity = serde_json::to_value(&*snapshot).unwrap();
        let object = identity.as_object_mut().unwrap();
        object.remove("signature");
        object.remove("snapshot_id");
        snapshot.snapshot_id =
            arkret_sdk::RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
                arkret_sdk::canonical::canonical::canonical_json_bytes(&identity).unwrap(),
            ));
        let unsigned =
            arkret_sdk::canonical::canonical::unsigned_value(&*snapshot, &["signature"]).unwrap();
        snapshot.signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmSnapshot,
            self.method.clone(),
            snapshot.created_at,
            &self.key,
        )
        .unwrap();
    }
}

/// Re-address and sign a Snapshot as the fixture Station, whose method and
/// key are the ones [`verified_realm_fixture_as`] puts in its key directory.
pub(crate) fn sign_fixture_snapshot(snapshot: &mut arkret_sdk::RealmStateSnapshot) {
    FixtureStation::did_web().sign_snapshot(snapshot);
}

/// A signed Event and Station commit checked against a fresh, nonce-bound
/// generation-0 authority chain. The returned pair is fit for accepted
/// projection tests; callers cannot obtain it without verifier success.
pub(crate) fn verified_realm_item(
    realm_id: RealmId,
    kind: &str,
    payload: Value,
) -> CommittedEventFullView {
    verified_realm_items(realm_id, vec![(kind.to_owned(), payload)])
        .into_iter()
        .next()
        .unwrap()
}

pub(crate) fn verified_realm_item_as(
    realm_id: RealmId,
    kind: &str,
    payload: Value,
    principal: &str,
    device_id: &str,
) -> CommittedEventFullView {
    verified_realm_items_as(
        realm_id,
        vec![(kind.to_owned(), payload)],
        principal,
        device_id,
    )
    .into_iter()
    .next()
    .unwrap()
}

/// One contiguous signed Realm stream after a verified genesis Commit.
pub(crate) fn verified_realm_items(
    realm_id: RealmId,
    entries: Vec<(String, Value)>,
) -> Vec<CommittedEventFullView> {
    verified_realm_items_as(
        realm_id,
        entries,
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    )
}

pub(crate) fn verified_realm_items_as(
    realm_id: RealmId,
    entries: Vec<(String, Value)>,
    principal: &str,
    device_id: &str,
) -> Vec<CommittedEventFullView> {
    verified_realm_fixture_as(realm_id, entries, principal, device_id).2
}

pub(crate) fn verified_realm_fixture_as(
    realm_id: RealmId,
    entries: Vec<(String, Value)>,
    principal: &str,
    device_id: &str,
) -> (
    RealmAuthorityBundle,
    RealmAuthorityKeyMap,
    Vec<CommittedEventFullView>,
) {
    verified_realm_fixture_signed_by(
        &FixtureStation::did_web(),
        realm_id,
        json!({}),
        entries,
        principal,
        device_id,
    )
}

/// One contiguous signed Realm stream governed by `station`. The input Realm
/// is a deterministic salt seed; callers use the returned bundle's derived
/// Realm identity. An explicit genesis payload retains its original salt.
pub(crate) fn verified_realm_fixture_signed_by(
    station: &FixtureStation,
    realm_id: RealmId,
    genesis_payload: Value,
    entries: Vec<(String, Value)>,
    principal: &str,
    device_id: &str,
) -> (
    RealmAuthorityBundle,
    RealmAuthorityKeyMap,
    Vec<CommittedEventFullView>,
) {
    let did = Did::new(if principal.starts_with("did:") {
        principal.to_owned()
    } else {
        format!("did:web:{principal}")
    })
    .unwrap();
    let event_signer = arkret_test_kit::keys::seeded_signer(
        did.clone(),
        DidUrl::new(format!("{did}#{device_id}")).unwrap(),
    );
    let actor = ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&did).unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let realm_seed = realm_id;
    let genesis_payload = if genesis_payload == json!({}) {
        let salt = arkret_sdk::GenesisSalt::new(arkret_sdk::canonical::base64url_encode(
            arkret_sdk::canonical::sha256_bytes(realm_seed.as_str().as_bytes()),
        ))
        .unwrap();
        arkret_sdk::RealmCreatePayload::new(
            arkret_sdk::RealmGenesis::new(
                arkret_sdk::RealmPurpose::Collaboration,
                salt,
                arkret_sdk::TrustDomainId::new("ak:trust_domain:fixture.example").unwrap(),
                arkret_sdk::SecurityClass::Standard,
                station.service_id.clone(),
                arkret_sdk::JoinRule::Invite,
                arkret_sdk::HistoryAccess::SinceJoin,
                arkret_sdk::Discoverability::InviteOnly,
                None,
                None,
            )
            .unwrap(),
        )
        .to_value()
        .unwrap()
    } else {
        genesis_payload
    };
    let genesis = SignedEventFixtureBuilder::new(
        EventKind::RealmCreate.as_str(),
        ScopeRef::RealmGenesis,
        actor.clone(),
        genesis_payload,
    )
    .with_created_at(time(0))
    .sign_verifiable(&event_signer)
    .unwrap()
    .expect_verifiable();
    // The genesis digest, not the fixture seed, identifies the signed Realm.
    let derived = genesis.require_realm_id().unwrap();
    let mut entries = entries;
    for (kind, payload) in &mut entries {
        if kind == "ak.member.state"
            && payload.get("realm_id").and_then(Value::as_str) == Some(realm_seed.as_str())
        {
            payload["realm_id"] = json!(derived);
        }
    }
    verified_realm_fixture_from_genesis(station, genesis, entries, principal, device_id)
}

/// Keep an already authored genesis and its derived identity intact while
/// sealing the fixture's complete accepting stream and authority bundle.
pub(crate) fn verified_realm_fixture_from_genesis(
    station: &FixtureStation,
    genesis: arkret_sdk::Event,
    entries: Vec<(String, Value)>,
    principal: &str,
    device_id: &str,
) -> (
    RealmAuthorityBundle,
    RealmAuthorityKeyMap,
    Vec<CommittedEventFullView>,
) {
    let did = Did::new(if principal.starts_with("did:") {
        principal.to_owned()
    } else {
        format!("did:web:{principal}")
    })
    .unwrap();
    let event_signer = arkret_test_kit::keys::seeded_signer(
        did.clone(),
        DidUrl::new(format!("{did}#{device_id}")).unwrap(),
    );
    let actor = ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&did).unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let realm_id = genesis.require_realm_id().unwrap().clone();
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let signed = |kind: &str, payload: Value, at| {
        // A Call MLS Commit is carried by the parent Realm stream, but the
        // producer signs the dedicated Call scope.
        let event_scope = if kind == EventKind::MlsCommit.as_str()
            && let Some(value) = payload.pointer("/governance_binding/effective_scope")
            && let Ok(call @ ScopeRef::Call { .. }) = serde_json::from_value(value.clone())
        {
            assert_eq!(call.authority_scope(), &scope);
            call
        } else {
            scope.clone()
        };
        SignedEventFixtureBuilder::new(kind, event_scope, actor.clone(), payload)
            .with_created_at(at)
            .sign_verifiable(&event_signer)
            .unwrap()
            .expect_verifiable()
    };
    let events = entries
        .into_iter()
        .enumerate()
        .map(|(index, (kind, payload))| signed(&kind, payload, time(2 + index as i64)))
        .collect::<Vec<_>>();
    let event_key = PublicKeyMaterial::Ed25519Raw {
        bytes: event_signer.verifying_key().to_bytes().to_vec(),
    };
    for signed_event in std::iter::once(&genesis).chain(events.iter()) {
        arkret_signatures::verify_event_producer_proof(
            signed_event,
            &event_key,
            arkret_sdk::DigestSuite::Sha256,
        )
        .unwrap();
    }
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let genesis_commit = station.seal_commit(StreamCommit {
        commit_id: StreamCommitId::from_digest([0x51; 32]),

        stream_ref: stream_ref.clone(),
        stream_position: 0,
        previous_commit_ref: None,
        event_ref: genesis.event_id.clone(),
        governance_generation: 0,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone()),
        committed_at: time(50),
        producer_signer_fact_digest: None,
        signature: station.pending_signature(),
    });
    let mut previous = genesis_commit.commit_id.clone();
    let items = events
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let position = (index + 1) as u64;
            let commit = station.seal_commit(StreamCommit {
                commit_id: StreamCommitId::from_digest(
                    [0x52u8.checked_add(index as u8).unwrap(); 32],
                ),

                stream_ref: stream_ref.clone(),
                stream_position: position,
                previous_commit_ref: Some(previous.clone()),
                event_ref: event.event_id.clone(),
                governance_generation: 0,
                authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    genesis.event_id.clone(),
                ),
                committed_at: time(50 + position as i64),
                producer_signer_fact_digest: None,
                signature: station.pending_signature(),
            });
            previous = commit.commit_id.clone();
            CommittedEventFullView { commit, event }
        })
        .collect::<Vec<_>>();
    let head = CommitStreamHead {
        stream_ref,
        stream_position: items.len() as u64,
        commit_id: previous,
    };
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm_id.clone(),
        current_generation: 0,
        current_service_id: station.service_id.clone(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce: Base64UrlString::new(NONCE.to_owned()).unwrap(),
        expires_at: time(110),
        signature: station.pending_signature(),
    };
    let unsigned =
        arkret_sdk::canonical::canonical::unsigned_value(&assertion, &["signature"]).unwrap();
    assertion.signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        station.method.clone(),
        time(50),
        &station.key,
    )
    .unwrap();
    let bundle = RealmAuthorityBundle {
        realm_id: realm_id.clone(),
        genesis_event: genesis,
        genesis_commit,
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: station.route.clone(),
        current_assertion: assertion,
    };
    arkret_sdk::RealmAuthorityBundleRequestBody {
        realm_id: bundle.realm_id.clone(),
        nonce: bundle.current_assertion.nonce.clone(),
    }
    .validate()
    .expect("fixture nonce must satisfy the public request contract");
    let keys = RealmAuthorityKeyMap::new().with_key(
        &station.method,
        PublicKeyMaterial::Ed25519Raw {
            bytes: station.key.verifying_key().to_bytes().to_vec(),
        },
    );
    let freshness =
        RealmAuthorityFreshness::new(time(100), Base64UrlString::new(NONCE.to_owned()).unwrap());
    let verified = verify_realm_authority_bundle(&bundle, &freshness, &keys).unwrap();
    for item in &items {
        verified.verify_committed_item(item, &keys).unwrap();
        let mut altered = item.clone();
        altered.commit.commit_id = StreamCommitId::from_digest([0x73; 32]);
        assert!(verified.verify_committed_item(&altered, &keys).is_err());
    }
    (bundle, keys, items)
}

pub(crate) fn endpoint_anchor() -> &'static arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture {
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    static ANCHOR: std::sync::LazyLock<HumanPcrOriginalsFixture> = std::sync::LazyLock::new(|| {
        let build = |device_seed| {
            HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
                station_id: &"ak:did_core:web:station.example".parse().unwrap(),
                endpoint: &url::Url::parse("https://principal.example/").unwrap(),
                root_seed: [1; 32],
                next_root_seed: [2; 32],
                device_seed,
                device_hpke_private_key: [8; 32],
                device_id: "ak:device:0196419b-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
                genesis_salt: arkret_wire::GenesisSalt::new(arkret_sdk::base64url_encode([3; 32]))
                    .unwrap(),
                created_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            })
            .unwrap()
        };
        build(arkret_test_kit::keys::development_signing_key_seed(
            build([4; 32]).device_verification_method.as_str(),
        ))
    });
    &ANCHOR
}

/// Real WebVH authority for tests that exercise a live or persisted directory.
pub(crate) fn anchor_directory(
    observed: arkret_canonical::Timestamp,
) -> arkret_models_crypto::KeysQueryResponseBody {
    let f = endpoint_anchor();
    let entry = &f.endpoint_auth_bundle;
    let cert = &entry.bundle.generation_entries[0].certificate;
    let mut key = vec![0xec, 1];
    key.extend(arkret_sdk::canonical::base64url_decode(cert.anchor_hpke_key.as_str()).unwrap());
    serde_json::from_value(serde_json::json!({
        "endpoint_auth_bundles":[entry],
        "device_keys":[{"account_id":f.account,"device_keys":{f.device_id.as_str():{
            "signer_evidence_id":"ak:signer_evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "endpoint_bundle_id":entry.endpoint_bundle_id,
            "trust_algorithms":cert.anchor_algorithms,
            "device_projection":{
                "device_signing_key_did":format!("did:key:{}",arkret_sdk::ed25519_pubkey_to_did_key_multibase(f.device_signing_key.verifying_key().as_bytes())),
                "hpke_key":arkret_sdk::canonical::encode_multibase_base58btc(key),
                "device_authorize_event_id":f.unit.founding_authorize().event_id,
                "authorized_device_generation":cert.device_generation,
                "device_status":"active",
                "attested_at":arkret_sdk::canonical::format_timestamp_canonical(observed),
                "expires_at":arkret_sdk::canonical::format_timestamp_canonical(fixture_expiry(
                    observed, arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation,
                )),
                "authorization_window":{"not_before":arkret_sdk::canonical::format_timestamp_canonical(cert.issued_at),"expires_at": null}
            }
        }}}],
        "device_generations":[{"account_id":f.account,"generation_state":{"current_device_generation":cert.device_generation}}]
    })).unwrap()
}

pub(crate) fn agent_endpoint(
    agent_id: arkret_wire::DidCoreId,
    method: arkret_wire::DidUrl,
    seed: [u8; 32],
    at: arkret_canonical::Timestamp,
) -> arkret_wire::EndpointAuthBundleEntry {
    use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
    use arkret_signatures::endpoint_auth::sign_endpoint_input;
    let f = endpoint_anchor();
    let mut bundle = f.endpoint_auth_bundle.bundle.clone();
    let proposal = EndpointCapabilityProposal {
        account_id: f.account.clone(),
        device_generation: 1,
        issuer_device_id: f.device_id.clone(),
        delegation_depth: 1,
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id,
            key_id: arkret_wire::AgentKeyId::new(method.as_str().split_once('#').unwrap().1)
                .unwrap(),
            verification_method: method.clone(),
            signing_key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            ))
            .unwrap(),
            agent_key_scope_digest: arkret_wire::Hash::new(
                arkret_sdk::canonical::canonical_sha256(&["read"]).unwrap(),
            )
            .unwrap(),
        },
        candidate_issued_at: at - jiff::SignedDuration::from_mins(1),
        not_before: at - jiff::SignedDuration::from_mins(1),
        expires_at: at + jiff::SignedDuration::from_hours((1) * 24),
    };
    let proof = proposal
        .clone()
        .with_candidate_pop(sign_endpoint_input(&proposal.signing_input().unwrap(), &seed).unwrap())
        .unwrap();
    let input = proof.issuer_signing_input(&proposal, at).unwrap();
    let cert = proof
        .finish(
            &proposal,
            at,
            &bundle.generation_entries[0].certificate.anchor_signing_key,
            sign_endpoint_input(&input, &f.device_signing_key.to_bytes()).unwrap(),
        )
        .unwrap();
    bundle.capability_certificates.push(cert);
    arkret_wire::EndpointAuthBundleEntry {
        endpoint_bundle_id: bundle.content_id().unwrap(),
        bundle,
    }
}

pub(crate) fn snapshot_response(snapshot: &arkret_wire::RealmStateSnapshot) -> serde_json::Value {
    let pages = snapshot.compact_pages().unwrap();
    assert_eq!(pages.len(), 1);
    serde_json::json!({"manifest":snapshot,"page":{"snapshot_id":snapshot.snapshot_id,"page_index":0,"entries":pages[0]}})
}

/// Keep signed fixtures within the registered lifetime from their actual issue cut.
pub(crate) fn fixture_expiry(
    issued: arkret_canonical::Timestamp,
    scenario: arkret_wire::ProtocolTimeToleranceScenario,
) -> arkret_canonical::Timestamp {
    issued + jiff::SignedDuration::from_millis(scenario.rule().max_lifetime_ms.unwrap())
}
