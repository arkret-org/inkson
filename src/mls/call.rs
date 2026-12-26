//! A direct call starts with a single local leaf. The accepted remote leg,
//! never the invitation or a list of chat members, selects the first Add.
use anyhow::{Context, Result, ensure};
use arkret_sdk::{
    AccountId, ActorId, CallId, CallRosterDelta, DeviceId, MlsEndpointIdentity, StreamCommitId,
};
use arkret_wire::EndpointId;

use crate::media::rtc::MediaJoinRequest;
use crate::runtime::input::StateStoreHandle;

mod rotation;
#[cfg(test)]
pub(crate) use rotation::merge_verified_removal_targets;
pub(crate) use rotation::{CallRotation, resolve_mls_governance_station};

#[derive(PartialEq)]
struct Leg {
    actor: ActorId,
    endpoint: EndpointId,
    commit: StreamCommitId,
}

impl Leg {
    fn has_identity(&self, identity: &MlsEndpointIdentity) -> bool {
        match (&self.endpoint, identity) {
            (
                EndpointId::Device { device_id },
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id: installed,
                },
            ) => self.actor.signing_principal_id() == Some(principal_id) && installed == device_id,
            (
                EndpointId::AgentRuntime {
                    verification_method,
                },
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method: installed,
                    ..
                },
            ) => {
                self.actor.signing_principal_id() == Some(agent_id)
                    && installed == verification_method
            }
            _ => false,
        }
    }
}

// An accepted parent leaf supplies only the selector for a remote runtime.
// The signed claim and the Call join still independently authorize the Add.
fn parent_runtime(
    state: &StateStoreHandle,
    join: &MediaJoinRequest,
    leg: &Leg,
    secret: &str,
) -> Result<MlsEndpointIdentity> {
    let (parent, checkpoint) = state
        .read(|store| {
            let view = store.call_product_view(&join.realm_id)?;
            let current = crate::current_projection::current_mls_group(&view.entries, &view.scope)?;
            let checkpoint = store.mls_checkpoint_for_scope(&view.scope)?;
            (current.current_key_access_revision == current.covered_key_access_revision
                && checkpoint.epoch == current.epoch
                && checkpoint.group_state_event_id.as_ref()
                    == Some(&current.current_mls_commit_event_ref))
            .then_some((view.scope, checkpoint))
        })
        .context("Call parent has no current verified Agent selector")?;
    let group = super::persistence::restore_envelope(&checkpoint, secret, checkpoint.epoch)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    ensure!(
        group.scope() == &parent,
        "Agent selector belongs to another group"
    );
    let mut identities = group
        .verified_leaf_bindings()?
        .into_iter()
        .filter(|leaf| leaf.actor_id == leg.actor && leg.has_identity(&leaf.endpoint));
    let identity = identities
        .next()
        .context("No authenticated Agent leaf for the winning leg")?;
    ensure!(
        identities.next().is_none(),
        "Ambiguous Agent endpoint in the parent group"
    );
    Ok(identity.endpoint)
}

fn legs(
    store: &crate::state::LocalStateStore,
    join: &MediaJoinRequest,
    local_join: &StreamCommitId,
) -> Option<Vec<Leg>> {
    if store.current_reset_required() || store.active_authority().as_ref() != Some(&join.account_id)
    {
        return None;
    }
    let view = store.call_product_view(&join.realm_id)?;
    let call = CallId::new(join.call_id.clone()).ok()?;
    let roster = view.call_roster_current(&call).ok()??;
    let mut local = false;
    let mut others = Vec::new();
    for entry in roster.entries {
        let CallRosterDelta::Join { participant } = entry.value else {
            continue;
        };
        if participant.actor_id.as_account_id() == Some(&join.account_id) {
            if entry.source_commit.commit_id != *local_join
                || !matches!(participant.endpoint,EndpointId::Device{ref device_id} if device_id.as_str()==join.device_id)
            {
                return None;
            }
            local = true;
        } else {
            others.push(Leg {
                actor: participant.actor_id,
                endpoint: participant.endpoint,
                commit: entry.source_commit.commit_id,
            });
        }
    }
    local.then_some(others)
}

pub(crate) async fn start(
    base: &str,
    token: &str,
    state: &StateStoreHandle,
    join: &MediaJoinRequest,
    payload: arkret_sdk::CallStatePayload,
) -> Result<StreamCommitId> {
    let account = &join.account_id;
    let device = DeviceId::new(join.device_id.clone())?;
    let scope = crate::media::rtc::call_scope(&join.realm_id, &join.call_id)
        .context("invalid Call scope")?;
    let lock = super::admission::mls_admission_authoring_lock(scope.effective_scope_key()?);
    let _guard = lock.lock().await;
    let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
    let submitter = api
        .event_submitter()?
        .with_authority(account.clone())
        .with_state_store(state.clone());
    submitter.drain_outbound().await?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        super::runtime::ensure_existing_account_mls_secret_durable(secure.as_ref(), account)
            .await?;
    payload.validate().map_err(anyhow::Error::msg)?;
    let leg = crate::operation::TypedOperationBuilder::new_for_actor::<
        arkret_sdk::event_spec::CallState,
    >(
        crate::transport::media::call_scope::parent_scope(&join.realm_id)?,
        arkret_sdk::ActorId::account(account.clone()),
        payload,
    )
    .target_ref(join.call_id.as_str())
    .build_sdk_event("inkson")?;
    let binding = super::governance_proof::genesis_binding(&scope).map_err(anyhow::Error::msg)?;
    let auth = submitter
        .mls_device_authorization(account, &device, None)
        .await?;
    let (checkpoint, summary) = super::runtime::generate_creator_epoch_zero(
        &scope,
        account,
        &device,
        &binding,
        &secret,
        Some(&auth),
    )
    .map_err(|e| anyhow::anyhow!(e.user_message()))?;
    let (operation, barrier) = state.write(|store| -> Result<_> {
        ensure!(
            store.mls_checkpoint_for_scope(&scope).is_none(),
            "Call already has a private checkpoint"
        );
        let operation = super::group_events::build_creator_mls_genesis_event_for_scope(
            store,
            &scope,
            &join.call_id,
            account.principal_id.as_str(),
            Some(&summary),
            Some(&binding),
        )
        .map_err(anyhow::Error::msg)?
        .context("no Call genesis operation")?;
        store
            .save_mls_checkpoint_for_scope(&scope, checkpoint)
            .map_err(anyhow::Error::msg)?;
        Ok((operation, store.begin_durable_flush()?))
    })?;
    barrier.wait().await?;
    let (commit, genesis) = submitter
        .submit_call_founder(&leg, &operation, summary.public_material())
        .await?;
    super::sidecar_bootstrap::publish_genesis(state, &scope, &genesis).await?;
    Ok(commit)
}

pub(crate) async fn admit_invited(
    base: &str,
    token: &str,
    state: &StateStoreHandle,
    join: &MediaJoinRequest,
    local_join: &StreamCommitId,
    invited: &std::collections::BTreeSet<AccountId>,
) -> Result<()> {
    for _ in 0..240 {
        if state.read(|s| legs(s, join, local_join).is_some_and(|peers| !peers.is_empty())) {
            return admit_peer(base, token, state, join, local_join, invited).await;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
    }
    anyhow::bail!("No invited endpoint joined this Call")
}

pub(crate) async fn admit_peer(
    base: &str,
    token: &str,
    state: &StateStoreHandle,
    join: &MediaJoinRequest,
    local_join: &StreamCommitId,
    invited: &std::collections::BTreeSet<AccountId>,
) -> Result<()> {
    for _ in 0..=invited.len() {
        if !admit_next(base, token, state, join, local_join, invited).await? {
            return Ok(());
        }
    }
    anyhow::bail!("Call roster changed repeatedly during initial admission")
}

async fn admit_next(
    base: &str,
    token: &str,
    state: &StateStoreHandle,
    join: &MediaJoinRequest,
    local_join: &StreamCommitId,
    invited: &std::collections::BTreeSet<AccountId>,
) -> Result<bool> {
    let scope = crate::media::rtc::call_scope(&join.realm_id, &join.call_id)
        .context("invalid Call scope")?;
    let lock = super::admission::mls_admission_authoring_lock(scope.effective_scope_key()?);
    let _guard = lock.lock().await;
    let authority = &join.account_id;
    let device = DeviceId::new(join.device_id.clone())?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        super::runtime::ensure_existing_account_mls_secret_durable(secure.as_ref(), authority)
            .await?;
    let read = || {
        state.read(|store| {
            let others = legs(store, join, local_join)?;
            if others.is_empty() {
                return None;
            }
            let group = crate::current_projection::current_mls_group(
                &store.call_product_view(&join.realm_id)?.entries,
                &scope,
            )?;
            let checkpoint = store.mls_checkpoint_for_scope(&scope)?;
            if group.current_key_access_revision != group.covered_key_access_revision
                || checkpoint.epoch != group.epoch
                || checkpoint.group_state_event_id.as_ref()
                    != Some(&group.current_mls_commit_event_ref)
            {
                return None;
            }
            Some((others, group, checkpoint))
        })
    };
    let mut cut = read();
    for _ in 0..60 {
        if cut.is_some() {
            break;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
        cut = read();
    }
    let (others, group, checkpoint) =
        cut.context("Call epoch or winning peer leg is unavailable")?;
    let local = super::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    ensure!(
        local.scope() == &scope,
        "Call private group differs from selected scope"
    );
    let leaves = local.verified_leaf_bindings()?;
    let mut missing = None;
    for leg in others {
        let peer = leg
            .actor
            .as_account_id()
            .context("Call peer requires an Account")?;
        if !invited.contains(peer) {
            continue;
        }
        if leaves
            .iter()
            .any(|leaf| leaf.actor_id == leg.actor && leg.has_identity(&leaf.endpoint))
        {
            continue;
        }
        missing = Some(leg);
        break;
    }
    let Some(leg) = missing else { return Ok(false) };
    let peer = leg
        .actor
        .as_account_id()
        .context("direct peer must be an Account")?;
    let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
    let http = api.sdk_http_client()?;
    let (target_device, target_agent) = match &leg.endpoint {
        EndpointId::Device { device_id } => (Some(device_id.as_str()), None),
        EndpointId::AgentRuntime { .. } => {
            let runtime = if let arkret_sdk::ScopeRef::Realm { realm_id } = scope.authority_scope()
                && state.read(|store| store.is_known_sidecar(realm_id.as_str()))
            {
                ensure!(
                    state.read(|store| store
                        .confirmed_call_audience(realm_id.as_str())
                        .is_some_and(|audience| audience
                            .agents()
                            .iter()
                            .any(|a| &a.agent_account_id == peer))),
                    "Private Call recipient is no longer admitted"
                );
                garth::agent_runtime::current_owned_agent_endpoint(
                    &http,
                    &leg.actor,
                    authority,
                    &garth::SystemClock,
                )
                .await?
                .context("Private Call requires the owner's current Agent runtime")?
            } else {
                parent_runtime(state, join, &leg, &secret)?
            };
            ensure!(
                leg.has_identity(&runtime),
                "Agent runtime differs from the winning Call endpoint"
            );
            (None, Some(runtime))
        }
    };
    let clients = crate::transport::EndpointClients::from_http(http);
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    let claim_id = crate::mls_api_helpers::generate_mls_claim_request_token()?;
    let outcome = clients
        .mls()
        .claim_key_package(
            peer.principal_id.as_str(),
            &scope,
            authority.principal_id.as_str(),
            device.as_str(),
            Some(peer.station_id.as_str()),
            &claim_id,
            target_device,
            scope.canonical_mls_group_id()?.as_str(),
            target_agent.as_ref(),
            Some(&leg.commit),
            None,
            None,
        )
        .await?;
    let [claim] = outcome.claims.as_slice() else {
        anyhow::bail!("Call requires exactly one winning endpoint")
    };
    ensure!(
        super::governance_proof::claimed_actor_id(claim, &outcome.claim_receipt)
            .map_err(anyhow::Error::msg)?
            == leg.actor,
        "Call claim changed the winning peer"
    );
    ensure!(
        match target_agent.as_ref() {
            Some(MlsEndpointIdentity::AgentRuntime {
                agent_id,
                verification_method,
                agent_key_authorize_event_id,
            }) =>
                claim.actor_id.signing_principal_id() == Some(agent_id)
                    && claim.endpoint.agent_verification_method() == Some(verification_method)
                    && &claim.authorization_event_id == agent_key_authorize_event_id,
            None => claim
                .endpoint
                .device_id()
                .is_some_and(|device| Some(device.as_str()) == target_device),
            _ => false,
        },
        "Call claim changed the winning endpoint or its authorization"
    );
    let check = || {
        read().is_some_and(|(others, cut, _)| {
            others.iter().any(|now| {
                now.commit == leg.commit && now.actor == leg.actor && now.endpoint == leg.endpoint
            }) && cut == group
        })
    };
    ensure!(check(), "Call roster changed during KeyPackage claim");
    let binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(group.current_mls_commit_event_ref.clone()),
        group.epoch,
        group.epoch.checked_add(1).context("Call epoch overflow")?,
        group.current_key_access_revision,
    )?;
    let draft = state
        .read(|store| {
            super::admission::build_admission_events_with_binding(
                store,
                secure.as_ref(),
                &scope,
                authority,
                authority.principal_id.as_str(),
                &device,
                claim,
                &claim_id,
                &outcome.claim_receipt,
                Some(&binding),
            )
        })
        .map_err(anyhow::Error::msg)?;
    let authored = submitter
        .author_for_direct_submission(&draft.commit)
        .await?;
    let welcomes = (draft.welcomes)(authored.event()).map_err(anyhow::Error::msg)?;
    ensure!(check(), "Call roster changed before admission");
    submitter
        .submit_mls_commit(
            authored,
            welcomes,
            device,
            draft.authority_hints,
            state,
            draft.public_material,
            draft.staged_checkpoint,
        )
        .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winning_agent_leg_selects_its_authorized_runtime_leaf() {
        let agent = crate::mls_api_helpers::principal_core_id(
            "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
        )
        .unwrap();
        let station = crate::mls_api_helpers::principal_core_id("did:web:station.example").unwrap();
        let method = arkret_sdk::DidUrl::new(
            "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-1",
        )
        .unwrap();
        let leg = Leg {
            actor: ActorId::account(AccountId::new(agent.clone(), station)),
            endpoint: EndpointId::AgentRuntime {
                verification_method: method.clone(),
            },
            commit: StreamCommitId::from_digest([32; 32]),
        };
        let authorization =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [17; 32]);
        let identity = MlsEndpointIdentity::agent_runtime(agent, method, authorization).unwrap();
        assert!(leg.has_identity(&identity));
    }
}
