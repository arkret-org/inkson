//! A direct call starts with a single local leaf. The accepted remote leg,
//! never the invitation or a list of chat members, selects the first Add.
use anyhow::{Context, Result, ensure};
use arkret_sdk::{AccountId, ActorId, CallId, CallRosterDelta, DeviceId, StreamCommitId};
use arkret_wire::EndpointId;

use crate::media::rtc::MediaJoinRequest;
use crate::runtime::input::StateStoreHandle;

struct Leg {
    actor: ActorId,
    endpoint: EndpointId,
    commit: StreamCommitId,
}

fn legs(
    store: &crate::state::LocalStateStore,
    join: &MediaJoinRequest,
    local_join: &StreamCommitId,
) -> Option<Vec<Leg>> {
    if store.current_reset_required()
        || store.realm_detail_invalidated(&join.realm_id)
        || store.active_authority().as_ref() != Some(&join.account_id)
    {
        return None;
    }
    let view = store
        .current_product_view()
        .filter(|view| view.complete_cut && view.realm_id == join.realm_id)?;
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
    local_join: &StreamCommitId,
) -> Result<()> {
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
    let auth = super::sidecar_bootstrap::creator_device_authorization(&submitter, account, &device)
        .await?;
    let check = || state.read(|s| legs(s, join, local_join).is_some_and(|other| other.is_empty()));
    for _ in 0..60 {
        if check() {
            break;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
    }
    ensure!(
        check(),
        "Call genesis requires an accepted sole originating leg"
    );
    let binding = super::governance_proof::genesis_binding(&scope).map_err(anyhow::Error::msg)?;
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
    ensure!(check(), "Call roster changed before genesis");
    let accepted = submitter
        .submit_genesis(&operation, summary.public_material())
        .await?;
    super::sidecar_bootstrap::publish_genesis(
        state,
        &scope,
        &arkret_sdk::EventId::new(accepted.event_id)?,
    )
    .await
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
                &store.current_product_view()?.entries,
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
        let EndpointId::Device { device_id } = &leg.endpoint else {
            continue;
        };
        if leaves.iter().any(|leaf|leaf.actor_id==leg.actor && matches!(&leaf.endpoint,arkret_sdk::MlsEndpointIdentity::HumanDevice{principal_id,device_id:installed} if principal_id==&peer.principal_id && installed==device_id)) {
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
    let EndpointId::Device { device_id } = &leg.endpoint else {
        anyhow::bail!("direct peer endpoint is not a device")
    };
    let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
    let clients = crate::transport::EndpointClients::from_http(api.sdk_http_client()?);
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    let claim_id = crate::mls_api_helpers::generate_mls_claim_request_id()?;
    let outcome = clients
        .mls()
        .claim_key_package(
            peer.principal_id.as_str(),
            &scope,
            authority.principal_id.as_str(),
            device.as_str(),
            Some(peer.station_id.as_str()),
            &claim_id,
            Some(device_id.as_str()),
            scope.canonical_mls_group_id()?.as_str(),
            None,
            Some(&leg.commit),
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
