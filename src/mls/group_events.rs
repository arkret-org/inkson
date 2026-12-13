//! MLS group-lifecycle Event construction: `ak.mls.genesis` for a creator
//! group and `ak.mls.commit` for any effective scope (Realm or
//! Sidecar), plus the atomic commit submission that carries the Welcome
//! deliveries the same transition produced.
//!
//! These two are the only shared MLS Events. Proposals travel inline in the
//! Commit bytes, and a Welcome is a producer-signed recipient delivery rather
//! than an Event, so it never gets its own commit.

use crate::operation::trim_realm_id;
use crate::state::LocalStateStore;

pub(crate) fn mls_base_epoch_ref_for_scope(
    state_store: &LocalStateStore,
    realm_id: &str,

    group_id: &str,
    epoch: u64,
) -> Result<String, String> {
    state_store
        .mls_group_state_ref_for_effective_scope(realm_id, group_id, epoch)
        .map(|event_id| event_id.to_string())
}

/// Build the `ak.mls.genesis` Event for a creator group that has local
/// epoch-zero material but no accepted Genesis yet.
///
/// Returns `None` when this scope already has an accepted Genesis whose exact
/// Event reference is available, or when there is no local epoch-zero material
/// to describe. An emitted marker without that reference is not a completed
/// bootstrap: rebuilding is safe because the submit path resolves a duplicate
/// to the already-accepted Event.
pub(crate) fn build_creator_mls_genesis_event(
    state_store: &mut LocalStateStore,
    realm_id: &str,
    actor_id: &str,
    fresh_summary: Option<&crate::mls::runtime::InitialMlsCheckpointSummary>,
) -> Result<Option<crate::operation::LocalOperation>, String> {
    build_creator_mls_genesis_event_for_effective_scope(
        state_store,
        realm_id,
        actor_id,
        fresh_summary,
    )
}

pub(crate) fn build_creator_mls_genesis_event_for_effective_scope(
    state_store: &mut LocalStateStore,
    realm_id: &str,

    actor_id: &str,
    fresh_summary: Option<&crate::mls::runtime::InitialMlsCheckpointSummary>,
) -> Result<Option<crate::operation::LocalOperation>, String> {
    build_creator_mls_genesis_event_for_scope(
        state_store,
        &effective_scope_for(realm_id, None)?,
        realm_id,
        actor_id,
        fresh_summary,
        None,
    )
}

pub(crate) fn build_creator_mls_genesis_event_for_sidecar_scope(
    state_store: &mut LocalStateStore,
    realm_id: &str,
    sidecar_id: &arkret_sdk::SidecarId,
    actor_id: &str,
    fresh_summary: Option<&crate::mls::runtime::InitialMlsCheckpointSummary>,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
) -> Result<Option<crate::operation::LocalOperation>, String> {
    build_creator_mls_genesis_event_for_scope(
        state_store,
        &effective_scope_for(realm_id, Some(sidecar_id))?,
        realm_id,
        actor_id,
        fresh_summary,
        Some(binding),
    )
}

pub(crate) fn build_creator_mls_genesis_event_for_scope(
    state_store: &mut LocalStateStore,
    effective_scope: &arkret_sdk::ScopeRef,
    realm_id: &str,
    actor_id: &str,
    fresh_summary: Option<&crate::mls::runtime::InitialMlsCheckpointSummary>,
    pinned_binding: Option<&arkret_sdk::MlsGovernanceBindingPayload>,
) -> Result<Option<crate::operation::LocalOperation>, String> {
    if state_store.mls_genesis_emitted_for_scope(effective_scope)
        && let Some(snapshot) = state_store.mls_checkpoint_for_scope(effective_scope)
        && state_store
            .mls_group_state_ref_for_scope(effective_scope, &snapshot.group_id, snapshot.epoch)
            .is_ok()
    {
        return Ok(None);
    }
    // Genesis describes the group at epoch zero, and only durable epoch-zero
    // material can produce a contract-correct one. A group without an accepted
    // Genesis is unusable and must stay fail-closed rather than be described
    // from a later epoch.
    let Some(summary) = fresh_summary else {
        return Ok(None);
    };
    if summary.realm_id != realm_id {
        return Ok(None);
    }

    let governance_binding = match pinned_binding {
        Some(binding) if binding.effective_scope() == effective_scope => binding.clone(),
        Some(_) => return Err("MLS Genesis binding names another effective scope".into()),
        None => crate::mls::governance_proof::genesis_binding(effective_scope)?,
    };
    let mut payload = crate::mls::runtime::build_mls_genesis_payload(summary, &governance_binding)
        .map_err(|err| err.user_message())?;
    let authority = state_store
        .active_authority()
        .filter(|account| account.principal_id.as_str() == actor_id)
        .ok_or_else(|| "MLS Genesis requires the selected creator Account".to_owned())?;
    if let arkret_sdk::ScopeRef::Sidecar { sidecar_id } = effective_scope {
        // The current floor may already have been raised by the project.
        // Only the signed creation determines if activation owes a strategy.
        let (_, histories) = state_store
            .verified_sidecar_inputs(sidecar_id.as_str())
            .map_err(|e| e.to_string())?;
        let row = histories
            .get(sidecar_id.as_str())
            .and_then(|history| history.first())
            .ok_or("Missing private creation")?;
        if row.commit.stream_position != 0
            || !row.event.is_sidecar_genesis()
            || row.event.actor_id.as_account_id() != Some(&authority)
            || arkret_sdk::SidecarId::from_event_id(&row.event.event_id) != *sidecar_id
        {
            return Err("Private creation differs from the selected owner or stream".into());
        }
        let creation: arkret_models_collaboration::events_payloads::RealmCreatePayload =
            serde_json::to_value(&row.event.payload)
                .and_then(serde_json::from_value)
                .map_err(|e| e.to_string())?;
        creation.object.validate().map_err(|e| e.to_string())?;
        payload.encryption_backup_strategy = (creation.object.encryption_mode
            == Some(arkret_sdk::SidecarEncryptionMode::PlaintextAllowed))
        .then_some(arkret_sdk::EncryptionBackupStrategy::EpochContentRoots);
    }
    let event = crate::operation::TypedOperationBuilder::new_for_actor::<
        arkret_sdk::event_spec::MlsGenesis,
    >(
        effective_scope.clone(),
        arkret_sdk::ActorId::account(authority),
        payload,
    )
    .target_ref(&summary.group_id)
    .build_sdk_event("inkson")
    .map(Some)
    .map_err(|err| format!("MLS genesis SDK Event conversion failed: {err}"))?;
    Ok(event)
}

fn effective_scope_for(
    realm_id: &str,

    sidecar_id: Option<&arkret_sdk::SidecarId>,
) -> Result<arkret_sdk::ScopeRef, String> {
    if let Some(sidecar_id) = sidecar_id {
        return Ok(arkret_sdk::ScopeRef::Sidecar {
            sidecar_id: sidecar_id.clone(),
        });
    }
    let realm = arkret_sdk::RealmId::new(trim_realm_id(realm_id))
        .map_err(|error| format!("invalid MLS Realm id: {error}"))?;
    Ok(arkret_sdk::ScopeRef::Realm { realm_id: realm })
}

/// Everything an `ak.mls.commit` needs from the local store, read once.
///
/// Held as owned values so the Event can be built after the group state it
/// describes has been staged; the store cannot be borrowed across that
/// boundary.
#[derive(Clone)]
pub(crate) struct MlsCommitBasis {
    actor_id: arkret_sdk::ActorId,
    effective_scope: arkret_sdk::ScopeRef,
    base_group_state_ref: arkret_sdk::EventId,
    governance_binding: arkret_sdk::MlsGovernanceBindingPayload,
    commit_envelope: arkret_sdk::MlsCommitEnvelope,
    covers_key_access_revision: u64,
    public_refs: (arkret_sdk::BlobRef, arkret_sdk::BlobRef),
}

impl MlsCommitBasis {
    /// Build the commit Event. Proposals are carried inside the Commit bytes,
    /// so nothing here waits on separately authored Events.
    pub(crate) fn build(self) -> Result<crate::operation::LocalOperation, String> {
        let payload = arkret_sdk::MlsCommitPayload::new(
            self.base_group_state_ref,
            self.covers_key_access_revision,
            &self.commit_envelope,
            self.governance_binding,
            self.public_refs.0,
            self.public_refs.1,
        )
        .map_err(|err| format!("MLS commit payload failed: {err}"))?;
        crate::operation::TypedOperationBuilder::new_for_actor::<arkret_sdk::event_spec::MlsCommit>(
            self.effective_scope,
            self.actor_id,
            payload,
        )
        .target_ref(self.commit_envelope.group_id.as_str())
        .build_sdk_event("inkson")
        .map_err(|err| format!("MLS commit SDK Event conversion failed: {err}"))
    }
}

pub(crate) fn mls_commit_basis_from_store(
    state_store: &LocalStateStore,
    realm_id: &str,

    account: &arkret_sdk::AccountId,
    staged: &crate::mls::runtime::StagedMlsCommit,
    sidecar_id: Option<&arkret_sdk::SidecarId>,
) -> Result<MlsCommitBasis, String> {
    // `previous_epoch` MUST be the SDK group's PRE-commit epoch so the
    // `next_epoch == previous_epoch + 1` invariant holds by construction.
    // `commit_envelope.epoch` is the POST-commit epoch (the authoring call
    // merges the pending commit before reading it), so the pre-commit epoch is
    // exactly one less. Deriving it from any refreshed view instead drifts
    // whenever the local group has advanced past the last observed epoch.
    let commit_envelope = &staged.envelope;
    let previous_epoch = commit_envelope.epoch.saturating_sub(1);
    let effective_scope = effective_scope_for(realm_id, sidecar_id)?;
    let base_group_state_ref = state_store.mls_group_state_ref_for_scope(
        &effective_scope,
        commit_envelope.group_id.as_str(),
        previous_epoch,
    )?;
    let governance_binding = crate::mls::governance_proof::binding_for_transition(
        state_store,
        &effective_scope,
        &commit_envelope.group_id,
        previous_epoch,
        commit_envelope.epoch,
    )?;
    Ok(MlsCommitBasis {
        actor_id: arkret_sdk::ActorId::account(account.clone()),
        effective_scope,
        base_group_state_ref,
        covers_key_access_revision: governance_binding.key_access_revision(),
        governance_binding,
        commit_envelope: commit_envelope.clone(),
        public_refs: staged.public_refs()?,
    })
}

pub(crate) fn mls_commit_event_from_store(
    state_store: &LocalStateStore,
    realm_id: &str,
    account: &arkret_sdk::AccountId,
    staged: &crate::mls::runtime::StagedMlsCommit,
) -> Result<crate::operation::LocalOperation, String> {
    mls_commit_event_from_store_for_effective_scope(state_store, realm_id, account, staged)
}

pub(crate) fn mls_commit_event_from_store_for_effective_scope(
    state_store: &LocalStateStore,
    realm_id: &str,

    account: &arkret_sdk::AccountId,
    staged: &crate::mls::runtime::StagedMlsCommit,
) -> Result<crate::operation::LocalOperation, String> {
    mls_commit_basis_from_store(state_store, realm_id, account, staged, None)?.build()
}

pub(crate) fn mls_commit_event_with_binding(
    state: &LocalStateStore,
    account: &arkret_sdk::AccountId,
    staged: &crate::mls::runtime::StagedMlsCommit,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
) -> Result<crate::operation::LocalOperation, String> {
    let envelope = &staged.envelope;
    binding.validate().map_err(|error| error.to_string())?;
    let base = state.mls_group_state_ref_for_scope(
        binding.effective_scope(),
        envelope.group_id.as_str(),
        binding.previous_epoch(),
    )?;
    if binding.base_group_state_ref() != Some(&base)
        || binding.next_epoch() != envelope.epoch
        || binding.mls_group_id().map_err(|error| error.to_string())? != envelope.group_id
    {
        return Err("MLS Commit binding differs from the exact staged transition".into());
    }
    MlsCommitBasis {
        actor_id: arkret_sdk::ActorId::account(account.clone()),
        effective_scope: binding.effective_scope().clone(),
        base_group_state_ref: base,
        governance_binding: binding.clone(),
        commit_envelope: envelope.clone(),
        public_refs: staged.public_refs()?,
        covers_key_access_revision: binding.key_access_revision(),
    }
    .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

    #[test]
    fn an_effective_scope_names_exactly_one_group_partition() {
        let realm = effective_scope_for(REALM, None).unwrap();
        let sidecar = effective_scope_for(
            REALM,
            Some(
                &arkret_sdk::SidecarId::new(
                    "ak:sidecar:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml".to_owned(),
                )
                .unwrap(),
            ),
        )
        .unwrap();
        assert!(matches!(realm, arkret_sdk::ScopeRef::Realm { .. }));
        assert!(matches!(sidecar, arkret_sdk::ScopeRef::Sidecar { .. }));
        assert_ne!(
            realm.canonical_mls_group_id().unwrap(),
            sidecar.canonical_mls_group_id().unwrap()
        );
    }
}
