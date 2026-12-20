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
        committed_at: commit.committed_at,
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
mod historical_result_tests;
