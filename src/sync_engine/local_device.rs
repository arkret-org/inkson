use super::*;

pub(super) async fn refresh_local_device_authoring_authority(
    http: &arkret_sdk::http_client::Client,
    ctx: &SyncEngineContext,
) -> anyhow::Result<()> {
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("active device signer is unavailable during refresh"))?;
    anyhow::ensure!(
        signer.device_id() == Some(ctx.device_id.as_str()),
        "active signer device differs from the account-sync device"
    );
    let signer_did = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(&signer_did)? == ctx.principal_id,
        "active signer principal differs from the account-sync principal"
    );
    let public_key = signer
        .public_key_multibase()
        .ok_or_else(|| anyhow::anyhow!("active endpoint signer has no public key"))?;
    let expected_key = format!("did:key:{public_key}");

    // A device-list notification fences retained authoring evidence before
    // the next exact keys/query refresh installs the current device root.
    let session_epoch = crate::identity::device_directory::session_cache_epoch();
    crate::identity::device_directory::fence_device_refresh();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
    ctx.state_store
        .write(|store| store.set_device_authoring_authority(None));
    let device_cache_epoch = crate::identity::device_directory::cache_epoch();
    let outcome =
        crate::transport::keys::query_keys(http, &ctx.account.authority, ctx.device_id.as_str())
            .await?;
    let device_id = arkret_sdk::DeviceId::new(ctx.device_id.clone())?;
    anyhow::ensure!(
        crate::identity::device_directory::session_cache_epoch() == session_epoch
            && crate::event_signer::active_signer()
                .is_some_and(|active| std::sync::Arc::ptr_eq(&active, &signer))
            && crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
                scope.authority == ctx.account.authority && scope.device_id == device_id
            })
            && ctx
                .state_store
                .read(|store| store.active_authority() == Some(ctx.account.authority.clone())),
        "device-list refresh crossed its session or authority fence"
    );
    anyhow::ensure!(
        outcome
            .devices_for(&ctx.account.authority)
            .and_then(|devices| devices.get(&device_id))
            .map(|record| record.device_projection.device_signing_key_did.as_str())
            == Some(expected_key.as_str()),
        "refreshed device projection does not match the active signer"
    );
    let generation =
        crate::identity::authoring_generation::principal_authoring_generation_from_keys(
            &outcome,
            &ctx.account.authority,
            ctx.device_id.as_str(),
        )?
        .ok_or_else(|| {
            anyhow::anyhow!("refreshed device projection has no active authoring generation")
        })?;
    let persisted =
        crate::identity::device_directory::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &ctx.account.authority,
            &device_id,
            generation,
        )
        .ok_or_else(|| anyhow::anyhow!("refreshed device authoring evidence is unavailable"))?;
    anyhow::ensure!(
        crate::identity::device_directory::restore_persisted_device_authoring_authority(
            device_cache_epoch,
            &ctx.account.authority,
            &device_id,
            &persisted,
        ),
        "refreshed device authoring evidence lost its cache epoch"
    );
    ctx.state_store
        .write(|store| store.set_device_authoring_authority(Some(persisted)));
    Ok(())
}

pub(super) fn removal_scope_stamp(
    store: &LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
    desired_members: &BTreeSet<arkret_sdk::ActorId>,
) -> Option<String> {
    let checkpoint = store.mls_checkpoint_for_scope(scope)?;
    let base =
        match store.mls_group_state_ref_for_scope(scope, &checkpoint.group_id, checkpoint.epoch) {
            Ok(base) => base,
            Err(_) => {
                tracing::warn!(
                    "MLS reconciliation checkpoint has no accepted group-state reference"
                );
                return None;
            }
        };
    let Some(current) = store.current_mls_group_for_scope(scope) else {
        tracing::warn!("MLS reconciliation verified current group result is unavailable");
        return None;
    };
    if current.effective_scope != *scope
        || current.epoch != checkpoint.epoch
        || current.current_mls_commit_event_ref != base
        || current.current_key_access_revision != current.covered_key_access_revision
    {
        tracing::warn!(
            scope_matches = current.effective_scope == *scope,
            epoch_matches = current.epoch == checkpoint.epoch,
            commit_matches = current.current_mls_commit_event_ref == base,
            key_access_covered =
                current.current_key_access_revision == current.covered_key_access_revision,
            "MLS reconciliation current result does not match local checkpoint"
        );
        return None;
    }
    arkret_sdk::canonical::canonical_sha256(&(
        checkpoint,
        base,
        current.current_key_access_revision,
        desired_members,
    ))
    .ok()
}

/// Compute the actors that still occupy verified MLS leaves but no longer
/// belong to the complete Station-projected desired roster.  The desired
/// roster is only a reconciliation trigger: the MLS runtime derives the exact
/// leaves from the restored group's verified bindings and the governing
/// Station validates the resulting public tree on submission.
pub(super) fn removal_targets(
    group_members: impl IntoIterator<Item = arkret_sdk::ActorId>,
    desired_members: &BTreeSet<arkret_sdk::ActorId>,
) -> Vec<arkret_sdk::ActorId> {
    let mut targets = group_members
        .into_iter()
        .filter(|actor| !desired_members.contains(actor))
        .collect::<Vec<_>>();
    targets.sort();
    targets.dedup();
    targets
}

pub(super) fn finish_removal_scope_round(
    store: &mut LocalStateStore,
    realm: &arkret_sdk::RealmId,
    relevant_scopes: &[(arkret_sdk::ScopeRef, BTreeSet<arkret_sdk::ActorId>)],
    scheduling: &mut RemovalSchedule,
    all_reconciled: bool,
) {
    let round = scheduling.scopes.entry(realm.clone()).or_default();
    let complete = all_reconciled
        && relevant_scopes.iter().all(|(scope, desired_members)| {
            let Ok(group) = scope.canonical_mls_group_id() else {
                return false;
            };
            removal_scope_stamp(store, scope, desired_members)
                .is_some_and(|stamp| round.empty.get(group.as_str()) == Some(&stamp))
        });
    if complete {
        // A completed discovery round is not proof that a newer HTTP
        // removal has reached this cut. Only the installed-gate pass can
        // settle a pending removal, even when this list is empty.
        if store.has_pending_member_removal(realm.as_str()) {
            return;
        }
        scheduling.pending.remove(realm);
        scheduling.scopes.remove(realm);
    } else {
        // Discovery may be incomplete while an Add or a private epoch catches
        // up. Keep the scheduled retry without inventing a member Remove.
        tracing::debug!(%realm, "MLS scope inventory remains pending; existing membership gates unchanged");
    }
}

/// Fence every asynchronous reconciliation boundary, including local installation.
pub(super) fn removal_session_current(
    start_generation: u64,
    generation: &crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
) -> bool {
    generation.get() == start_generation
        && ctx
            .state_store
            .read(|store| store.active_authority())
            .as_ref()
            == Some(&ctx.account.authority)
        && crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
            scope.authority == ctx.account.authority && scope.device_id == ctx.account.device_id
        })
}

/// Reconcile occupied RFC MLS leaves with the authenticated Station. Local
/// membership projections are never negative authority for an MLS Remove.
pub(super) fn removal_schedule_lock(
    schedule: &std::sync::Mutex<RemovalSchedule>,
) -> Option<std::sync::MutexGuard<'_, RemovalSchedule>> {
    match schedule.lock() {
        Ok(guard) => Some(guard),
        Err(error) => {
            tracing::error!(%error, "MLS removal schedule is poisoned; reconciliation remains pending");
            None
        }
    }
}
