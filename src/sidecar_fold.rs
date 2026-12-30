//! Local historical sender evidence for the shared Sidecar exchange fold.
use std::collections::BTreeMap;

use anyhow::Context as _;
use arkret_sdk::{AccountId, EncryptedEnvelope, Event, SidecarExchangeProjection};
use garth::sidecar_exchange::{ExchangeEvidence, RebuiltExchanges};

use crate::state::LocalStateStore;

type GroupViewKey = (String, String, u64, String);

/// Disposable within one verified fold. Restore each historical MLS tree once,
/// while still checking every Event's proof, signer and encrypted payload.
struct FoldValidationCache {
    device: Option<crate::state::PersistedDeviceAuthoringAuthority>,
    agents: BTreeMap<GroupViewKey, arkret_sdk::mls::AgentMlsSignerView>,
    authors: BTreeMap<GroupViewKey, arkret_sdk::mls::AuthorGroupStateView>,
}

impl FoldValidationCache {
    fn new(store: &LocalStateStore) -> Self {
        Self {
            device: store.load().device_authoring_authority,
            agents: BTreeMap::new(),
            authors: BTreeMap::new(),
        }
    }

    fn key(event: &Event, envelope: &EncryptedEnvelope) -> anyhow::Result<GroupViewKey> {
        Ok((
            arkret_sdk::canonical::canonical_json_string(&event.scope_ref)?,
            event.scope_ref.canonical_mls_group_id()?.to_string(),
            envelope.encryption_context.epoch(),
            envelope.encryption_context.group_state_ref().to_string(),
        ))
    }
}

fn decrypt_with_secure_store(
    store: &LocalStateStore,
    controller: &AccountId,
    event: &Event,
    envelope: &EncryptedEnvelope,
    validation: &mut FoldValidationCache,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<Vec<u8>> {
    envelope.validate()?;
    event.validate_proof_bindings_with_digest_suite(
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    let local = validation
        .device
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Sidecar fold awaits its local authorized device"))?;
    anyhow::ensure!(
        &local.account_id == controller,
        "Sidecar fold belongs to another controller Account"
    );
    let sender = arkret_sdk::mls_basic_credential_identity(event.actual_signer())?;
    if event.account_device_producer()?.is_none() {
        let group_id = event.scope_ref.canonical_mls_group_id()?;
        let key = FoldValidationCache::key(event, envelope)?;
        let view = if let Some(view) = validation.agents.get(&key) {
            view.clone()
        } else {
            let view = crate::mls::runtime::ordinary_agent_mls_author_view_for_scope(
                store,
                secure_store,
                controller,
                &local.device_id,
                &event.scope_ref,
                group_id.as_str(),
                envelope.encryption_context.epoch(),
                envelope.encryption_context.group_state_ref().as_str(),
            )
            .or_else(|| {
                store.historical_content_rosters.private_signer_view(
                    controller,
                    &event.scope_ref,
                    envelope,
                )
            })
            .ok_or_else(|| {
                anyhow::anyhow!("Sidecar fact awaits its exact historical Agent MLS leaf")
            })?;
            validation
                .authors
                .insert(key.clone(), view.group_state.clone());
            validation.agents.insert(key, view.clone());
            view
        };
        let binding = crate::identity::agent_signer_evidence::OrdinaryAgentMlsBinding {
            view: &view,
            group_id: group_id.as_str(),
            epoch: envelope.encryption_context.epoch(),
            group_state_ref: envelope.encryption_context.group_state_ref().as_str(),
        };
        anyhow::ensure!(
            crate::identity::agent_signer_evidence::verify_cached_event(
                &serde_json::to_value(event)?,
                store,
                Some(binding)
            ) == crate::identity::agent_signer_evidence::CachedAgentEventVerdict::Verified,
            "Sidecar fact awaits authenticated historical Agent signer and MLS binding evidence"
        );
    }
    let payload = crate::mls::runtime::encrypted_payload_from_verified_original(
        store,
        secure_store,
        controller,
        &local.device_id,
        event,
        envelope,
        &sender,
    )
    .ok_or_else(|| anyhow::anyhow!("Sidecar fact awaits its exact accepted MLS state"))?;
    crate::mls::runtime::decrypt_application_payload_for_scope_from_verified_sender(
        store,
        secure_store,
        event.scope_ref.effective_scope_key()?,
        controller,
        &local.device_id,
        &payload,
        &event.scope_ref,
        &sender,
    )
    .ok_or_else(|| anyhow::anyhow!("Sidecar fact could not be authenticated and decrypted"))
}

fn eligible_agents_with_secure_store(
    store: &LocalStateStore,
    controller: &AccountId,
    event: &Event,
    envelope: &EncryptedEnvelope,
    agents: &[arkret_sdk::DidCoreId],
    validation: &mut FoldValidationCache,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<bool> {
    let local = validation
        .device
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Sidecar fold awaits its local authorized device"))?;
    let group_id = event.scope_ref.canonical_mls_group_id()?;
    let key = FoldValidationCache::key(event, envelope)?;
    let view = if let Some(view) = validation.authors.get(&key) {
        view.clone()
    } else {
        let view = crate::mls::runtime::verified_author_group_view_for_scope(
            store,
            secure_store,
            controller,
            &local.device_id,
            &event.scope_ref,
            group_id.as_str(),
            envelope.encryption_context.epoch(),
            envelope.encryption_context.group_state_ref().as_str(),
        )
        .or_else(|| {
            store
                .historical_content_rosters
                .private_signer_view(controller, &event.scope_ref, envelope)
                .map(|v| v.group_state)
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Sidecar eligibility awaits its exact historical MLS leaf set")
        })?;
        validation.authors.insert(key, view.clone());
        view
    };
    Ok(agents.iter().all(|agent| {
        view.active_leaves.iter().any(|leaf| {
            let arkret_sdk::mls::AuthorLeafCredential::Basic { identity } = &leaf.credential else {
                return false;
            };
            arkret_sdk::decode_mls_basic_credential_identity(identity).is_ok_and(|actor| {
                actor.as_account_id().is_some_and(|account| {
                    account.principal_id == *agent && account.station_id == controller.station_id
                })
            })
        })
    }))
}

pub(crate) fn rebuild(
    store: &LocalStateStore,
    controller: &AccountId,
    realm: &str,
) -> anyhow::Result<Vec<SidecarExchangeProjection>> {
    Ok(rebuild_with_closes(store, controller, realm)?.0)
}

pub(crate) fn rebuild_with_closes(
    store: &LocalStateStore,
    controller: &AccountId,
    realm: &str,
) -> anyhow::Result<RebuiltExchanges> {
    let id = store
        .private_stream_for_project(controller, realm)?
        .ok_or_else(|| anyhow::anyhow!("Private project cut has not been verified"))?;
    let (snapshot, histories) = store.verified_sidecar_inputs(&id)?;
    let keys = crate::secure_key_store::default_secure_key_store("inkson");
    let mut evidence = LocalEvidence {
        store,
        controller,
        keys: keys.as_ref(),
        validation: FoldValidationCache::new(store),
    };
    let (projections, mut closes) =
        garth::sidecar_exchange::rebuild(controller, realm, &snapshot, &histories, &mut evidence)?;
    // All readers fold the same verified history. Only the device that
    // authored the request schedules an automatic close. A sibling reading
    // the same reply must not independently seal a second terminal control.
    if !closes.is_empty() {
        let local = evidence.validation.device.as_ref();
        let history = histories
            .get(id.as_str())
            .context("Missing verified Sidecar history")?;
        let origins = history
            .iter()
            .map(|row| (&row.event.event_id, &row.event))
            .collect::<BTreeMap<_, _>>();
        closes.retain(|(_, control)| {
            local.is_some_and(|device| {
                origins
                    .get(&control.request_event_id)
                    .is_some_and(|request| local_producer(request, controller, &device.device_id))
            })
        });
    }
    Ok((projections, closes))
}

fn local_producer(event: &Event, controller: &AccountId, device: &arkret_sdk::DeviceId) -> bool {
    matches!(event.account_device_producer(), Ok(Some(origin))
        if &origin.account_id == controller && &origin.device_id == device)
}

struct LocalEvidence<'a> {
    store: &'a LocalStateStore,
    controller: &'a AccountId,
    keys: &'a dyn crate::secure_key_store::SecureKeyStore,
    validation: FoldValidationCache,
}

impl ExchangeEvidence for LocalEvidence<'_> {
    fn decrypt(&mut self, event: &Event, envelope: &EncryptedEnvelope) -> garth::Result<Vec<u8>> {
        decrypt_with_secure_store(
            self.store,
            self.controller,
            event,
            envelope,
            &mut self.validation,
            self.keys,
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))
    }

    fn admits(
        &mut self,
        event: &Event,
        envelope: &EncryptedEnvelope,
        agents: &[arkret_sdk::DidCoreId],
    ) -> garth::Result<bool> {
        eligible_agents_with_secure_store(
            self.store,
            self.controller,
            event,
            envelope,
            agents,
            &mut self.validation,
            self.keys,
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod mls_tests;
