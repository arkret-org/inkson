//! Historical signing keys supplied by the authenticated Account Station.

use std::collections::BTreeSet;

use arkret_sdk::DidUrl;
#[cfg(test)]
use arkret_sdk::RealmId;
use arkret_sdk::signatures::PublicKeyMaterial;
#[cfg(test)]
use arkret_sdk::{DidCoreId, SignerKeyResolution, SignerKeysQueryRequestBody};
#[cfg(test)]
use garth::historical_agent_keys::query_selector;
use garth::historical_agent_keys::{
    EventAgentSelector, did_from_method_for_actor, event_agent_identity, selector_from_candidate,
    selector_from_committed_event, verify_event_producer,
};
use serde_json::Value;

use crate::state::{
    CachedHistoricalAgentSignerKey, HistoricalAgentEventCandidate, LocalStateStore,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CachedAgentEventVerdict {
    NotAgent,
    Verified,
    Rejected,
    Unresolved,
}

pub(crate) struct OrdinaryAgentMlsBinding<'a> {
    pub view: &'a arkret_sdk::mls::AgentMlsSignerView,
    pub group_id: &'a str,
    pub epoch: u64,
    pub group_state_ref: &'a str,
}

struct HistoricalKeyPort<'a>(&'a crate::runtime::input::StateStoreHandle);

fn endpoint_pins(owner: &arkret_wire::AccountId) -> Option<arkret_wire::EndpointAuthPins> {
    garth::endpoint_auth::retained_pins(
        crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        owner,
    )
    .ok()
}

fn historical_key(
    entry: &CachedHistoricalAgentSignerKey,
    selector: &EventAgentSelector,
    recipient: &arkret_wire::AccountId,
) -> Option<[u8; 32]> {
    garth::historical_agent_keys::historical_key(entry, selector, recipient, endpoint_pins)
}

impl garth::historical_agent_keys::HistoricalAgentKeyPort for HistoricalKeyPort<'_> {
    fn owner_pins(&self, owner: &arkret_wire::AccountId) -> Option<arkret_wire::EndpointAuthPins> {
        endpoint_pins(owner)
    }

    fn recipient(&self) -> Option<arkret_sdk::AccountId> {
        self.0.read(LocalStateStore::active_authority)
    }
    fn generation(&self) -> u64 {
        crate::identity::device_directory::cache_epoch()
    }
    fn candidates(&self) -> Vec<HistoricalAgentEventCandidate> {
        self.0
            .read(LocalStateStore::historical_agent_event_candidates)
    }
    fn cached_keys(
        &self,
        actor: &arkret_sdk::ActorId,
        method: &DidUrl,
    ) -> Vec<CachedHistoricalAgentSignerKey> {
        self.0
            .read(|store| store.historical_agent_signer_keys(actor, method))
    }
    fn store_if_current(
        &self,
        recipient: &arkret_sdk::AccountId,
        generation: u64,
        entries: Vec<CachedHistoricalAgentSignerKey>,
    ) -> Result<bool, String> {
        self.0.write(|store| {
            if generation != crate::identity::device_directory::cache_epoch()
                || store.active_authority().as_ref() != Some(recipient)
            {
                return Err("historical signer response arrived after account changed".into());
            }
            store.verified_projection_transaction(|store| {
                let mut changed = false;
                for entry in entries {
                    changed |= store.store_historical_agent_signer_key(entry)?;
                }
                Ok(changed)
            })
        })
    }
}

pub(crate) async fn prefetch_durable_historical_agent_keys(
    http: &arkret_sdk::http_client::Client,
    state_store: &crate::runtime::input::StateStoreHandle,
) -> bool {
    let report = garth::historical_agent_keys::resolve_historical_agent_keys(
        http,
        &HistoricalKeyPort(state_store),
        &crate::event_submit::InksonHostClock,
    )
    .await;
    for error in report.errors {
        tracing::warn!(%error, "historical Agent signer query remains pending");
    }
    report.changed
}

/// Index one row only after its carrier crossed the fresh Realm authority
/// verifier. This helper stays private so a shape-only account frame or scan
/// cannot pass its ordinary `CommittedEventView` directly.
fn index_verified_committed_event(
    store: &mut LocalStateStore,
    view: &arkret_wire::CommittedEventView,
) -> Result<bool, String> {
    view.validate_shape().map_err(|error| error.to_string())?;
    let commit = view.commit();
    let Some(event) = view.reducer_input() else {
        return Ok(false);
    };
    if event.stream_ref().map_err(|e| e.to_string())? != commit.stream_ref {
        return Err("historical Agent row crosses streams".to_owned());
    }
    let Some(recipient) = store.active_authority() else {
        return Ok(false);
    };
    let target_ref = arkret_wire::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };
    let Some(selector) = selector_from_committed_event(
        commit.producer_signer_fact_digest.clone(),
        commit.committed_at,
        event.clone(),
        target_ref.clone(),
        &recipient.station_id,
    ) else {
        return Ok(false);
    };
    store.index_historical_agent_event_candidate(HistoricalAgentEventCandidate {
        authority_chain_verified: true,
        committed_at: Some(commit.committed_at),
        producer_signer_fact_digest: commit.producer_signer_fact_digest.clone(),
        recipient_account_id: recipient,
        stream_ref: selector.stream_ref,
        target_ref,
        accepted_event: selector.accepted_event,
        agent_actor_id: selector.agent_actor_id,
        agent_id: selector.agent_id,
        verification_method: selector.verification_method,
        receiver_id: selector.receiver_id,
        indexed_at_unix_ms: crate::clock::now_unix_ms(),
    })
}

pub(crate) fn index_verified_committed_page(
    store: &mut LocalStateStore,
    page: &impl crate::transport::own_station_results::AcceptedPageRows,
) -> Result<usize, String> {
    if page
        .accepted_account()
        .is_some_and(|account| store.active_authority().as_ref() != Some(account))
    {
        return Err("ordinary signer page belongs to another account store".into());
    }
    let mut changed = 0;
    for view in page.accepted_rows()? {
        changed += usize::from(index_verified_committed_event(store, view)?);
    }
    Ok(changed)
}

pub(crate) fn verify_cached_event(
    envelope: &Value,
    store: &LocalStateStore,
    mls_binding: Option<OrdinaryAgentMlsBinding<'_>>,
) -> CachedAgentEventVerdict {
    let Some((event, ..)) = event_agent_identity(envelope) else {
        return CachedAgentEventVerdict::NotAgent;
    };
    let Some(recipient) = store.active_authority() else {
        return CachedAgentEventVerdict::Unresolved;
    };
    let candidates = store.historical_agent_event_candidates_for_event(&event.event_id);
    if candidates.is_empty() {
        return CachedAgentEventVerdict::Unresolved;
    }
    let mut matched = false;
    for candidate in candidates {
        let Some(selector) = selector_from_candidate(&candidate, &event, &recipient.station_id)
        else {
            continue;
        };
        for entry in store
            .historical_agent_signer_keys(&selector.agent_actor_id, &selector.verification_method)
        {
            let Some(key) = historical_key(&entry, &selector, &recipient) else {
                continue;
            };
            matched = true;
            if let Some(binding) = &mls_binding {
                if did_from_method_for_actor(&selector.verification_method, &selector.agent_id)
                    .is_none()
                {
                    continue;
                }
                let claim = arkret_sdk::mls::AgentMlsSignerClaim {
                    group_id: binding.group_id,
                    epoch: binding.epoch,
                    group_state_ref: binding.group_state_ref,
                    signer_actor_id: &selector.agent_actor_id,
                    signing_key: &key,
                    agent_key_authorize_event_id: &entry.authorization_ref.event_id,
                };
                if let Err(error) =
                    arkret_sdk::mls::verify_ordinary_agent_mls_binding(binding.view, &claim)
                {
                    tracing::warn!(event_id = %event.event_id, %error, "historical Agent message MLS binding rejected");
                    continue;
                }
            }
            if verify_event_producer(&selector, &key) {
                return CachedAgentEventVerdict::Verified;
            }
        }
    }
    if matched {
        CachedAgentEventVerdict::Rejected
    } else {
        CachedAgentEventVerdict::Unresolved
    }
}

/// Historical attribution belongs to one accepted Event, independently of the
/// Agent's current inventory or lifecycle. It never grants current authority.
pub(crate) fn verified_historical_agent_author(
    event_id: &arkret_sdk::EventId,
    scope_key: &str,
    actor: &arkret_sdk::ActorId,
    store: &LocalStateStore,
) -> bool {
    store
        .historical_agent_event_candidates_for_event(event_id)
        .into_iter()
        .any(|candidate| {
            let event = &candidate.accepted_event;
            event
                .scope_ref
                .effective_scope_key()
                .is_ok_and(|key| key == scope_key)
                && &event.actor_id == actor
                && event.actual_signer() == actor
                && serde_json::to_value(event).is_ok_and(|envelope| {
                    verify_cached_event(&envelope, store, None) == CachedAgentEventVerdict::Verified
                })
        })
}

pub(crate) fn verified_cached_agent_event_endpoint(
    event: &arkret_sdk::Event,
    store: &LocalStateStore,
) -> Option<arkret_sdk::SignalSequenceEndpoint> {
    let envelope = serde_json::to_value(event).ok()?;
    if verify_cached_event(&envelope, store, None) != CachedAgentEventVerdict::Verified {
        return None;
    }
    let recipient = store.active_authority()?;
    let mut digests = BTreeSet::new();
    for candidate in store.historical_agent_event_candidates_for_event(&event.event_id) {
        let selector = selector_from_candidate(&candidate, event, &recipient.station_id)?;
        for entry in store
            .historical_agent_signer_keys(&selector.agent_actor_id, &selector.verification_method)
        {
            if let Some(key) = historical_key(&entry, &selector, &recipient) {
                let material = PublicKeyMaterial::Ed25519Raw {
                    bytes: key.to_vec(),
                };
                digests.insert(material.raw_ed25519_digest().ok()?);
            }
        }
    }
    let mut digests = digests.into_iter();
    let public_key_digest = digests.next()?;
    if digests.next().is_some() {
        return None;
    }
    Some(arkret_sdk::SignalSequenceEndpoint::AgentKey { public_key_digest })
}

#[cfg(test)]
mod historical_result_tests {
    use serde_json::json;

    use super::*;

    fn committed_ref(
        event_id: arkret_sdk::EventId,
        position: u64,
        seed: u8,
    ) -> arkret_wire::CommittedEventRef {
        arkret_wire::CommittedEventRef {
            event_id,
            commit_id: arkret_sdk::StreamCommitId::from_digest([seed; 32]),
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
                )
                .unwrap(),
            },
            stream_position: position,
        }
    }

    fn fixture() -> (EventAgentSelector, CachedHistoricalAgentSignerKey, [u8; 32]) {
        let intent: arkret_sdk::EventIntent = serde_json::from_value(json!({
            "kind":"ak.message.create",
            "scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
            "actor_id":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"}},
            "created_at":"2026-05-19T00:00:00.000Z",
            "payload":{"strand_id":"ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9","track_name":"discussion","content":{"kind":"ak.content.text","body":"historical"}}
        })).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let event = crate::operation::author_intent_for_test(intent).into_event();
        let mut authored = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_sdk::DigestSuite::Sha256,
        )
        .unwrap();
        let signer = crate::event_signer::InksonEventSigner::from_dyn_signer(
            std::sync::Arc::new(
                arkret_sdk::signatures::proof::Ed25519DetachedJwsSigner::new(
                    signing_key,
                    "did:web:agent.example#agent-key".to_owned(),
                ),
            ),
            "did:web:agent.example".to_owned(),
            arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: public_key.to_vec(),
            },
        );
        signer.sign_envelope(&mut authored).unwrap();
        let event = authored.into_event();
        let recipient = arkret_sdk::AccountId::new(
            DidCoreId::new("ak:did_core:web:reader.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let target_ref = committed_ref(event.event_id.clone(), 7, 7);
        let selector = EventAgentSelector {
            producer_signer_fact_digest: None,
            committed_at: event.producer_proof.as_ref().unwrap().created_at,
            stream_ref: event.stream_ref().unwrap(),
            agent_actor_id: event.actor_id.clone(),
            agent_id: event.actor_id.signing_principal_id().unwrap().clone(),
            verification_method: DidUrl::new("did:web:agent.example#agent-key").unwrap(),
            target_ref,
            receiver_id: recipient.station_id.clone(),
            accepted_event: event,
        };
        let entry = CachedHistoricalAgentSignerKey {
            endpoint_auth_bundle: Some(crate::test_support::committed_event::agent_endpoint(
                selector.agent_id.clone(),
                selector.verification_method.clone(),
                [31; 32],
                selector.committed_at,
            )),
            recipient_account_id: recipient,
            stream_ref: selector.stream_ref.clone(),
            target_ref: selector.target_ref.clone(),
            receiver_id: selector.receiver_id.clone(),
            accepted_at: selector
                .accepted_event
                .producer_proof
                .as_ref()
                .unwrap()
                .created_at,
            actor: selector.agent_actor_id.clone(),
            verification_method: selector.verification_method.clone(),
            public_key_base64url: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                public_key,
            ))
            .unwrap(),
            authorization_ref: committed_ref(
                arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9; 32]),
                3,
                9,
            ),
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_sdk::StreamCommitId::from_digest([10; 32]),
                stream_position: 11,
            },
            governance_generation: 2,
            cached_at_unix_ms: 1,
        };
        (selector, entry, public_key)
    }

    fn committed_view(selector: &EventAgentSelector) -> arkret_wire::CommittedEventView {
        arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
            event: selector.accepted_event.clone(),
            commit: arkret_wire::StreamCommit {
                commit_id: selector.target_ref.commit_id.clone(),

                stream_ref: selector.target_ref.stream_ref.clone(),
                stream_position: selector.target_ref.stream_position,
                previous_commit_ref: Some(arkret_sdk::StreamCommitId::from_digest([6; 32])),
                event_ref: selector.target_ref.event_id.clone(),
                governance_generation: 2,
                authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [5; 32]),
                ),
                committed_at: selector
                    .accepted_event
                    .producer_proof
                    .as_ref()
                    .unwrap()
                    .created_at,
                producer_signer_fact_digest: None,
                signature: arkret_wire::DetachedObjectSignature {
                    verification_method: DidUrl::new("did:web:station.example#commit-key").unwrap(),
                    created_at: selector
                        .accepted_event
                        .producer_proof
                        .as_ref()
                        .unwrap()
                        .created_at,
                    signature: arkret_sdk::Base64UrlString::new("AA").unwrap(),
                },
            },
        })
    }

    #[test]
    fn device_and_service_producers_do_not_fill_the_agent_query_budget() {
        let (selector, ..) = fixture();
        let mut device = selector.accepted_event.clone();
        device.producer_proof.as_mut().unwrap().verification_method = DidUrl::new(
            "did:web:agent.example#ak:device:0196419b-0000-7000-8000-0000000000f1".to_owned(),
        )
        .unwrap();
        assert!(device.account_device_producer().unwrap().is_some());
        assert!(event_agent_identity(&serde_json::to_value(device).unwrap()).is_none());
        let mut service = selector.accepted_event;
        service.actor_id = arkret_sdk::ActorId::service(selector.agent_id);
        assert!(event_agent_identity(&serde_json::to_value(service).unwrap()).is_none());
    }

    #[test]
    fn historical_result_keeps_original_admission_without_source_provenance() {
        let (selector, entry, key) = fixture();
        assert_ne!(
            entry.target_ref, entry.authorization_ref,
            "historical target and key authorization are independent coordinates"
        );
        assert_eq!(
            historical_key(&entry, &selector, &entry.recipient_account_id),
            Some(key)
        );
        let value = serde_json::to_value(&entry).unwrap();
        assert!(value.get("signer_evidence_dependencies").is_none());
        let decoded: CachedHistoricalAgentSignerKey = serde_json::from_value(value).unwrap();
        assert_eq!(
            historical_key(&decoded, &selector, &entry.recipient_account_id),
            Some(key)
        );
        let mut independently_timed = entry.clone();
        independently_timed.accepted_at += jiff::SignedDuration::from_secs(1);
        assert_eq!(
            historical_key(&independently_timed, &selector, &entry.recipient_account_id),
            Some(key),
            "authorization acceptance time is not the producer proof timestamp"
        );
        assert_eq!(
            query_selector(&selector).committed_event_ref(),
            Some(&arkret_sdk::HistoricalTargetRef::from_committed_ref(
                &selector.target_ref
            ))
        );
    }

    #[test]
    fn same_event_id_at_a_different_commit_coordinate_does_not_hit_the_cache() {
        let (mut selector, entry, _) = fixture();
        selector.producer_signer_fact_digest = Some(
            arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(
                b"another producer fact",
            ))
            .unwrap(),
        );
        assert!(historical_key(&entry, &selector, &entry.recipient_account_id).is_none());
        selector = fixture().0;
        selector.target_ref.commit_id = arkret_sdk::StreamCommitId::from_digest([42; 32]);
        assert!(historical_key(&entry, &selector, &entry.recipient_account_id).is_none());

        selector = fixture().0;
        selector.target_ref.stream_position += 1;
        assert!(historical_key(&entry, &selector, &entry.recipient_account_id).is_none());
    }

    #[test]
    fn authorization_stream_may_be_the_agents_separate_pcr() {
        let (selector, mut entry, key) = fixture();
        entry.authorization_ref.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: RealmId::new(
                "ak:realm:AUkVX3O4YS1KHnF-rBBp6xN650srYAO3w11NkWM23fXI".to_owned(),
            )
            .unwrap(),
        };
        assert_ne!(
            entry
                .authorization_ref
                .stream_ref
                .require_realm_id()
                .unwrap(),
            selector.stream_ref.require_realm_id().unwrap()
        );
        assert_eq!(
            historical_key(&entry, &selector, &entry.recipient_account_id),
            Some(key)
        );
        let mut store = crate::state::isolated_store_for_tests("historical-separate-pcr");
        store.switch_test_account("did:web:reader.example");
        let recipient = store.active_authority().unwrap();
        entry.recipient_account_id = recipient.clone();
        entry.receiver_id = recipient.station_id.clone();
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        store.store_historical_agent_signer_key(entry).unwrap();
        assert_eq!(
            verify_cached_event(
                &serde_json::to_value(selector.accepted_event).unwrap(),
                &store,
                None
            ),
            CachedAgentEventVerdict::Verified
        );
    }

    #[test]
    fn a_bare_event_from_a_current_projection_stays_unresolved() {
        let (selector, ..) = fixture();
        let mut store = crate::state::isolated_store_for_tests("historical-bare-projection");
        store.switch_test_account("did:web:reader.example");
        let envelope = serde_json::to_value(selector.accepted_event).unwrap();
        assert_eq!(
            verify_cached_event(&envelope, &store, None),
            CachedAgentEventVerdict::Unresolved
        );
    }

    #[test]
    fn historical_author_attribution_needs_exact_evidence_but_no_current_inventory() {
        let (selector, mut entry, _) = fixture();
        let mut store = crate::state::isolated_store_for_tests("historical-agent-attribution");
        store.switch_test_account("did:web:reader.example");
        let recipient = store.active_authority().unwrap();
        entry.recipient_account_id = recipient.clone();
        entry.receiver_id = recipient.station_id;
        let event = &selector.accepted_event;
        let attributed = |store: &LocalStateStore| {
            verified_historical_agent_author(
                &event.event_id,
                event.require_realm_id().unwrap().as_str(),
                &event.actor_id,
                store,
            )
        };
        assert!(!attributed(&store));
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        assert!(
            !attributed(&store),
            "an accepted carrier alone cannot identify an Agent"
        );
        store.store_historical_agent_signer_key(entry).unwrap();
        assert!(
            attributed(&store),
            "historical identity does not depend on a current roster"
        );
        assert!(!verified_historical_agent_author(
            &event.event_id,
            "ak:realm:AUkVX3O4YS1KHnF-rBBp6xN650srYAO3w11NkWM23fXI",
            &event.actor_id,
            &store,
        ));
        let mut other_account = event.actor_id.as_account_id().unwrap().clone();
        other_account.station_id = DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
        assert!(!verified_historical_agent_author(
            &event.event_id,
            event.require_realm_id().unwrap().as_str(),
            &arkret_sdk::ActorId::account(other_account),
            &store,
        ));
        assert!(!verified_historical_agent_author(
            &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [84; 32]),
            event.require_realm_id().unwrap().as_str(),
            &event.actor_id,
            &store,
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn changed_realm_projection_resolves_agent_reply_without_an_account_frame() {
        use std::io::{Read, Write};

        // Coordinate with tests that replace the shared session/device epoch
        // while this real HTTP query is waiting for its historical response.
        let _session = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let (selector, mut entry, _) = fixture();
        let mut store = crate::state::isolated_store_for_tests("realm-agent-reply-query");
        store.switch_test_account("did:web:reader.example");
        let recipient = store.active_authority().unwrap();
        entry.recipient_account_id = recipient.clone();
        entry.receiver_id = recipient.station_id.clone();
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
        let read = shared.clone();
        let write = shared.clone();
        let handle = crate::runtime::input::StateStoreHandle::new(
            move |callback| callback(&read.lock().unwrap()),
            move |callback| callback(&mut write.lock().unwrap()),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let expected_selector = query_selector(&selector);
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "Realm stream did not query its pending signer"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            // Windows can retain the listener's nonblocking mode on accepted sockets.
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut request = loop {
                let mut chunk = [0u8; 4096];
                let count = socket.read(&mut chunk).unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
                if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                    assert!(headers.starts_with("post /_arkret/self/signer-keys/resolve http/1.1"));
                    assert!(headers.contains("authorization: bearer reader-grant"));
                    let length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .unwrap()
                        .trim()
                        .parse::<usize>()
                        .unwrap();
                    if bytes.len() >= end + 4 + length {
                        break serde_json::from_slice::<SignerKeysQueryRequestBody>(
                            &bytes[end + 4..end + 4 + length],
                        )
                        .unwrap();
                    }
                }
            };
            assert!(request.recipient_account_id.is_none());
            assert!(request.recipient_actor_id.is_none());
            request.recipient_account_id = Some(recipient);
            assert_eq!(request.queries, vec![expected_selector.clone()]);
            let bundle = entry.endpoint_auth_bundle.unwrap();
            let outcome = arkret_sdk::SignerKeyQueryResponseBody {
                endpoint_auth_bundles: vec![bundle.clone()],
                recipient_actor_id: None,
                request_id: request.request_id.clone(),
                stream_ref: request.stream_ref.clone(),
                recipient_account_id: request.recipient_account_id.clone(),
                resolutions: vec![SignerKeyResolution::HistoricalResolved {
                    endpoint_auth_bundle_id: bundle.endpoint_auth_bundle_id,
                    selector: expected_selector,
                    key: arkret_sdk::ResolvedSignerKey {
                        public_key_base64url: entry.public_key_base64url,
                        authorization_ref: entry.authorization_ref,
                        revision: entry.revision,
                        governance_generation: entry.governance_generation,
                    },
                    accepted_at: entry.accepted_at,
                }],
            };
            outcome.validate_for_request(&request).unwrap();
            let response = serde_json::to_string(&outcome).unwrap();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", response.len(), response).unwrap();
        });
        use arkret_sdk::http_client::own_station_results::{
            OwnStationSessionSnapshot, OwnStationSessionSource, OwnStationStateClient,
        };
        struct Source(OwnStationSessionSnapshot);
        impl OwnStationSessionSource for Source {
            fn snapshot(&self) -> arkret_sdk::http_client::Result<OwnStationSessionSnapshot> {
                Ok(self.0.clone())
            }
        }
        let account = handle.read(LocalStateStore::active_authority).unwrap();
        let station = account.station_id.clone();
        let base_url = format!("http://{address}/");
        let binding = arkret_sdk::StationConnectionBinding {
            service_id: station.clone(),
            base_url: base_url.clone(),
            trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
        };
        let session = OwnStationSessionSnapshot::new(
            binding.clone(),
            account,
            station.clone(),
            arkret_wire::SessionGrantRef::new(
                station,
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            0,
            "reader-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
        let raw = arkret_sdk::http_client::Client::builder(base_url.parse().unwrap())
            .allow_insecure_localhost()
            .auth(arkret_sdk::http_client::Auth::Bearer("reader-grant".into()))
            .build()
            .unwrap();
        // Credential possession alone does not identify a live caller session.
        let refused = garth::historical_agent_keys::resolve_historical_agent_keys(
            &raw,
            &HistoricalKeyPort(&handle),
            &crate::event_submit::InksonHostClock,
        )
        .await;
        assert!(!refused.changed);
        assert_eq!(refused.errors.len(), 1);
        assert!(refused.errors[0].contains("authenticated own-Station session"));
        let http = OwnStationStateClient::new(raw, binding, std::sync::Arc::new(Source(session)))
            .unwrap()
            .http_client()
            .unwrap();
        let envelope = serde_json::to_value(&selector.accepted_event).unwrap();
        assert_eq!(
            handle.read(|store| verify_cached_event(&envelope, store, None)),
            CachedAgentEventVerdict::Unresolved
        );
        assert!(
            crate::realm_events_engine::resolve_stream_agent_keys(&http, &handle, true)
                .await
                .unwrap()
        );
        server.join().unwrap();
        assert_eq!(
            handle.read(|store| verify_cached_event(&envelope, store, None)),
            CachedAgentEventVerdict::Verified
        );
        let garth::DecodedInbound::Message(message) = garth::InboundDecoder::new()
            .try_decode_event(selector.accepted_event.clone())
            .unwrap()
        else {
            panic!("fixture is an ordinary Agent reply");
        };
        let event = garth::ClientEvent::Message(message);
        handle.read(|store| {
            let (_, endpoint) = crate::realm_events_engine::accepted_direct_message_final(
                &event,
                arkret_sdk::DigestSuite::Sha256,
                store,
            )
            .unwrap();
            assert!(matches!(
                endpoint,
                arkret_sdk::SignalSequenceEndpoint::AgentKey { .. }
            ));
        });
        assert!(
            !crate::realm_events_engine::resolve_stream_agent_keys(&http, &handle, false)
                .await
                .unwrap()
        );
    }

    #[test]
    fn chat_verifies_historical_agent_without_unsigned_projection_marker() {
        let (selector, mut entry, _) = fixture();
        let mut store = crate::state::isolated_store_for_tests("historical-agent-chat");
        store.switch_test_account("did:web:reader.example");
        let recipient = store.active_authority().unwrap();
        entry.recipient_account_id = recipient.clone();
        entry.receiver_id = recipient.station_id.clone();
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        let envelope = serde_json::to_value(&selector.accepted_event).unwrap();
        assert!(
            envelope
                .pointer("/unsigned/agent_authorization_admission")
                .is_none()
        );
        use crate::views::chat::model::{ChatProofVerdict, verify_chat_envelope_proof_for_realm};
        assert_eq!(
            verify_chat_envelope_proof_for_realm(
                selector.stream_ref.require_realm_id().unwrap().as_str(),
                &envelope,
                Some(&store),
                None
            ),
            ChatProofVerdict::Unresolved
        );
        store.store_historical_agent_signer_key(entry).unwrap();
        assert_eq!(
            verify_chat_envelope_proof_for_realm(
                selector.stream_ref.require_realm_id().unwrap().as_str(),
                &envelope,
                Some(&store),
                None
            ),
            ChatProofVerdict::Verified
        );
        let mut tampered = envelope;
        tampered["payload"]["content"]["body"] = json!("tampered");
        assert_eq!(
            verify_chat_envelope_proof_for_realm(
                selector.stream_ref.require_realm_id().unwrap().as_str(),
                &tampered,
                Some(&store),
                None
            ),
            ChatProofVerdict::Rejected
        );
    }

    #[test]
    fn candidate_builder_persists_exact_coordinate_after_external_verification() {
        // This unit test enters the private row builder directly; the synthetic
        // Commit signature is not an authority proof. Production can call it
        // only through index_verified_committed_page(VerifiedScanPage).
        let (selector, mut entry, _) = fixture();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("inkson-historical-coordinate-{stamp}.json"));
        let expected_recipient;
        {
            let mut store = LocalStateStore::with_path(path.clone());
            store.switch_test_account("did:web:reader.example");
            expected_recipient = store.active_authority().unwrap();
            entry.recipient_account_id = expected_recipient.clone();
            entry.receiver_id = expected_recipient.station_id.clone();
            assert!(
                index_verified_committed_event(&mut store, &committed_view(&selector),).unwrap()
            );
            let candidates = store.historical_agent_event_candidates();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].target_ref, selector.target_ref);
            assert!(
                store
                    .store_historical_agent_signer_key(entry.clone())
                    .unwrap()
            );
        }
        let mut reopened = LocalStateStore::with_path(path.clone());
        reopened.switch_test_account("did:web:reader.example");
        assert_eq!(reopened.active_authority(), Some(expected_recipient));
        assert_eq!(
            reopened.historical_agent_event_candidates()[0].target_ref,
            selector.target_ref
        );
        assert_eq!(
            reopened.historical_agent_signer_keys(
                &selector.agent_actor_id,
                &selector.verification_method
            )[0]
            .authorization_ref,
            entry.authorization_ref
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn mismatched_commit_event_reference_is_never_indexed() {
        let (selector, ..) = fixture();
        let mut view = committed_view(&selector);
        if let arkret_wire::CommittedEventView::Full(full) = &mut view {
            full.commit.event_ref =
                arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [44; 32]);
        }
        let mut store = crate::state::isolated_store_for_tests("historical-row-mismatch");
        store.switch_test_account("did:web:reader.example");
        assert!(index_verified_committed_event(&mut store, &view).is_err());
        assert!(store.historical_agent_event_candidates().is_empty());
    }

    #[test]
    fn legacy_shape_only_candidates_and_cached_keys_are_not_trusted() {
        let (selector, mut entry, _) = fixture();
        let mut store = crate::state::isolated_store_for_tests("legacy-agent-candidate");
        store.switch_test_account("did:web:reader.example");
        let recipient = store.active_authority().unwrap();
        entry.recipient_account_id = recipient.clone();
        entry.receiver_id = recipient.station_id.clone();
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        store.store_historical_agent_signer_key(entry).unwrap();
        let mut legacy = store.load();
        let keys = legacy
            .historical_agent_event_candidates
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for key in keys {
            let candidate = legacy
                .historical_agent_event_candidates
                .get_mut(&key)
                .unwrap();
            let mut old_value = serde_json::to_value(&*candidate).unwrap();
            old_value
                .as_object_mut()
                .unwrap()
                .remove("authority_chain_verified");
            *candidate = serde_json::from_value(old_value).unwrap();
            assert!(!candidate.authority_chain_verified);
        }
        store.save(legacy);
        assert!(store.historical_agent_event_candidates().is_empty());
        assert!(
            store
                .historical_agent_signer_keys_for_realm(
                    selector.stream_ref.require_realm_id().unwrap().as_str()
                )
                .is_empty()
        );
        assert_eq!(
            verify_cached_event(
                &serde_json::to_value(selector.accepted_event).unwrap(),
                &store,
                None,
            ),
            CachedAgentEventVerdict::Unresolved
        );
    }

    #[test]
    fn historical_result_isolated_by_full_account_actor_and_admission() {
        let (selector, entry, _) = fixture();
        let mut recipient = entry.recipient_account_id.clone();
        recipient.station_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(historical_key(&entry, &selector, &recipient).is_none());
        let mut foreign = entry.clone();
        foreign.actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            selector.agent_id.clone(),
            recipient.station_id.clone(),
        ));
        assert!(historical_key(&foreign, &selector, &entry.recipient_account_id).is_none());
        foreign = entry.clone();
        foreign.receiver_id = recipient.station_id;
        assert!(historical_key(&foreign, &selector, &entry.recipient_account_id).is_none());
    }

    #[test]
    fn station_result_does_not_bypass_the_real_event_signature() {
        let (mut selector, _, key) = fixture();
        assert!(verify_event_producer(&selector, &key));
        let wrong = ed25519_dalek::SigningKey::from_bytes(&[41; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_event_producer(&selector, &wrong));
        selector.accepted_event.created_at += jiff::SignedDuration::from_secs(1);
        assert!(!verify_event_producer(&selector, &key));
    }

    #[test]
    fn delegated_agent_signature_binds_record_actor_and_executing_account() {
        let (mut selector, mut entry, key) = fixture();
        let mut event = selector.accepted_event.clone();
        event.executed_by = Some(event.actor_id.clone());
        event.actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        event.producer_proof = None;
        let mut authored = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_sdk::DigestSuite::Sha256,
        )
        .unwrap();
        let signer = crate::event_signer::InksonEventSigner::from_dyn_signer(
            std::sync::Arc::new(
                arkret_sdk::signatures::proof::Ed25519DetachedJwsSigner::new(
                    ed25519_dalek::SigningKey::from_bytes(&[31; 32]),
                    "did:web:agent.example#agent-key".to_owned(),
                ),
            ),
            "did:web:agent.example".to_owned(),
            arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_vec(),
            },
        );
        signer.sign_envelope(&mut authored).unwrap();
        selector.accepted_event = authored.into_event();
        selector.target_ref.event_id = selector.accepted_event.event_id.clone();
        let (_, principal, method) =
            event_agent_identity(&serde_json::to_value(&selector.accepted_event).unwrap()).unwrap();
        assert_eq!(principal, selector.agent_id);
        assert_eq!(method, selector.verification_method);
        assert!(verify_event_producer(&selector, &key));
        let mut store = crate::state::isolated_store_for_tests("delegated-agent-aad");
        store.switch_test_account("did:web:reader.example");
        entry.recipient_account_id = store.active_authority().unwrap();
        entry.receiver_id = entry.recipient_account_id.station_id.clone();
        entry.target_ref = selector.target_ref.clone();
        index_verified_committed_event(&mut store, &committed_view(&selector)).unwrap();
        store.store_historical_agent_signer_key(entry).unwrap();
        let domain = crate::views::chat::model::verified_chat_sender_domain_for_realm(
            selector.stream_ref.require_realm_id().unwrap().as_str(),
            &serde_json::to_value(&selector.accepted_event).unwrap(),
            Some(&store),
            None,
        )
        .unwrap();
        assert_eq!(
            domain,
            arkret_sdk::mls_basic_credential_identity(selector.accepted_event.actual_signer())
                .unwrap()
        );
        assert_ne!(
            domain,
            arkret_sdk::mls_basic_credential_identity(&selector.accepted_event.actor_id).unwrap()
        );
        selector.accepted_event.executed_by =
            Some(arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                selector.agent_id.clone(),
                DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
            )));
        assert!(!verify_event_producer(&selector, &key));
    }
}
