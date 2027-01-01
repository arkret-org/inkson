//! Self-preservation and forced-epoch-advance MLS commit construction.
//!
//! Every builder here stages a commit against the device's installed group and
//! returns the wire `MlsCommitEnvelope` together with the encrypted staged
//! state. The commit is not merged while authoring: OpenMLS keeps it pending,
//! and it becomes this device's epoch only when
//! `ArkretMlsGroup::install_accepted_commit` merges it after the governance
//! Station has committed the `ak.mls.commit` Event into the scope's own stream.
//! Persisting the staged state is therefore mandatory, not optional: a restart
//! between authoring and acceptance must still be able to merge the accepted
//! commit.

use arkret_sdk::{AccountId, DeviceId};

use super::{
    MlsRuntimeError, idle_self_update_jitter_passed, load_device_checkpoint_secret,
    should_force_epoch_advance,
};
use crate::secure_key_store::SecureKeyStore;

/// The staged result of one authored MLS transition.
pub struct StagedMlsCommit {
    pub public_material: (Vec<u8>, Vec<u8>),
    /// The wire Commit the `ak.mls.commit` Event carries.
    pub envelope: arkret_sdk::MlsCommitEnvelope,
    /// The encrypted group state holding the pending commit, persisted before
    /// submission so acceptance can always be merged.
    pub staged_checkpoint: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
}

impl StagedMlsCommit {
    pub(crate) fn public_refs(&self) -> Result<(arkret_sdk::BlobRef, arkret_sdk::BlobRef), String> {
        Ok((
            arkret_sdk::BlobRef::from_bytes(&self.public_material.0),
            arkret_sdk::BlobRef::from_bytes(&self.public_material.1),
        ))
    }
}

fn staged_checkpoint(
    group: &arkret_sdk::ArkretMlsGroup,
    realm_id: &str,
    secret: &str,
) -> Result<garth::mls::checkpoint::MlsLocalCheckpointEnvelope, MlsRuntimeError> {
    let post_state = group
        .export_state_record()
        .map_err(|err| MlsRuntimeError::Export(err.to_string()))?;
    let serialized_state = serde_json::to_vec(&post_state)
        .map_err(|err| MlsRuntimeError::Serialize(format!("MLS state record: {err}")))?;
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|err| MlsRuntimeError::Commit(format!("MLS checkpoint salt: {err}")))?;
    garth::mls::checkpoint::encrypt_state(
        realm_id,
        &post_state.group_id,
        post_state.epoch,
        &serialized_state,
        secret,
        &salt,
    )
    .map_err(|error| MlsRuntimeError::Encrypt(error.to_string()))
}

fn restore_for_commit(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    effective_scope: &arkret_sdk::ScopeRef,
    authority: &AccountId,
    device_id: &DeviceId,
) -> Result<(arkret_sdk::ArkretMlsGroup, String), MlsRuntimeError> {
    // A Call checkpoint is keyed by CallId, but its projection belongs to the parent.
    let parent = effective_scope.authority_scope();
    parent
        .validate_chat()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    let realm_id = parent
        .require_realm_id()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    super::validate_realm_projection(state_store, realm_id.as_str())?;
    let snapshot = state_store
        .mls_checkpoint_for_scope(effective_scope)
        .ok_or(MlsRuntimeError::MissingWelcome)?;
    let secret = load_device_checkpoint_secret(secure_store, authority, device_id)
        .map_err(MlsRuntimeError::DeviceSecret)?;
    // Bind the commit to the accepted epoch floor so a stale or rolled-back
    // local checkpoint cannot silently fork the group from an outdated epoch.
    let epoch_floor = super::accepted_mls_epoch_floor_for_scope(state_store, effective_scope);
    let group = crate::mls::persistence::restore_envelope(&snapshot, &secret, epoch_floor)
        .map_err(|err| MlsRuntimeError::CheckpointRestore(err.to_string()))?;
    Ok((group, secret))
}

/// Stage the native Sidecar's derived member withdrawal or access rotation.
/// The caller supplies the exact verified authority cut.
#[cfg(test)]
pub(crate) fn build_sidecar_access_commit(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    authority: &AccountId,
    device_id: &DeviceId,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
    removed_actors: &[arkret_sdk::ActorId],
) -> Result<StagedMlsCommit, MlsRuntimeError> {
    binding
        .validate()
        .map_err(|error| MlsRuntimeError::Commit(error.to_string()))?;
    let scope = binding.effective_scope();
    if !matches!(scope, arkret_sdk::ScopeRef::Realm { realm_id } if state_store.verified_sidecar_inputs(realm_id.as_str()).is_ok())
    {
        return Err(MlsRuntimeError::Commit(
            "Sidecar access rotation requires its native scope".into(),
        ));
    }
    let (mut group, secret) =
        restore_for_commit(state_store, secure_store, scope, authority, device_id)?;
    let base = state_store
        .mls_group_state_ref_for_scope(scope, &group.group_id(), group.epoch())
        .map_err(MlsRuntimeError::Commit)?;
    if binding.base_group_state_ref() != Some(&base)
        || binding.previous_epoch() != group.epoch()
        || binding.next_epoch() != group.epoch().checked_add(1).unwrap_or(0)
        || group.group_id()
            != scope
                .canonical_mls_group_id()
                .map_err(|error| MlsRuntimeError::Commit(error.to_string()))?
        || removed_actors.contains(&arkret_sdk::ActorId::account(authority.clone()))
        || group.identity().actor_id != arkret_sdk::ActorId::account(authority.clone())
        || group.identity().endpoint
            != arkret_sdk::MlsEndpointIdentity::human_device(
                authority.principal_id.clone(),
                device_id.clone(),
            )
    {
        return Err(MlsRuntimeError::Commit(
            "Sidecar access rotation differs from its exact private base or controller".into(),
        ));
    }
    let envelope = if removed_actors.is_empty() {
        group.self_update_commit_with_governance_binding(binding)
    } else {
        group
            .remove_members_by_actor_with_governance_binding(removed_actors, binding)
            .map(|removed| removed.commit)
    }
    .map_err(|error| MlsRuntimeError::Commit(error.to_string()))?;
    Ok(StagedMlsCommit {
        public_material: group
            .pending_public_group_state_bytes(&envelope, binding)
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
        envelope,
        staged_checkpoint: staged_checkpoint(
            &group,
            scope
                .effective_scope_key()
                .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
            &secret,
        )?,
    })
}

fn scope_for(
    realm_id: &str,
    sidecar_id: Option<&arkret_sdk::RealmId>,
) -> Result<arkret_sdk::ScopeRef, MlsRuntimeError> {
    if let Some(sidecar_id) = sidecar_id {
        return Ok(arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        });
    }
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned())
        .map_err(|error| MlsRuntimeError::Commit(format!("invalid Realm id: {error}")))?;
    Ok(arkret_sdk::ScopeRef::Realm { realm_id: realm })
}

/// Operator-forced MLS epoch rotation through a real `self_update_commit`.
///
/// The caller MUST submit the matching `ak.mls.commit` and install the staged
/// state only after the Station accepts it.
pub fn force_epoch_rotation_commit(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    realm_id: &str,
    authority: &AccountId,
    device_id: &DeviceId,
) -> Result<StagedMlsCommit, MlsRuntimeError> {
    force_epoch_rotation_commit_for_effective_scope(
        state_store,
        secure_store,
        realm_id,
        authority,
        device_id,
    )
}

pub fn force_epoch_rotation_commit_for_effective_scope(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    realm_id: &str,

    authority: &AccountId,
    device_id: &DeviceId,
) -> Result<StagedMlsCommit, MlsRuntimeError> {
    let effective_scope = scope_for(realm_id, None)?;
    let (mut group, secret) = restore_for_commit(
        state_store,
        secure_store,
        &effective_scope,
        authority,
        device_id,
    )?;
    let binding = crate::mls::governance_proof::binding_for_transition(
        state_store,
        &effective_scope,
        group.group_id().as_str(),
        group.epoch(),
        group
            .epoch()
            .checked_add(1)
            .ok_or_else(|| MlsRuntimeError::Commit("MLS epoch overflow".to_owned()))?,
    )
    .map_err(MlsRuntimeError::Commit)?;
    let envelope = group
        .self_update_commit_with_governance_binding(&binding)
        .map_err(|err| MlsRuntimeError::Commit(err.to_string()))?;
    let staged_checkpoint = staged_checkpoint(&group, realm_id, &secret)?;
    Ok(StagedMlsCommit {
        public_material: group
            .pending_public_group_state_bytes(&envelope, &binding)
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
        envelope,
        staged_checkpoint,
    })
}

/// Stage against the exact binding obtained from the durable signed current,
/// retaining it for the outer Event instead of resolving a moving UI view.
pub(crate) fn force_epoch_rotation_commit_with_binding(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
    authority: &AccountId,
    device_id: &DeviceId,
) -> Result<StagedMlsCommit, MlsRuntimeError> {
    let scope = binding.effective_scope();
    let realm_id = scope
        .effective_scope_key()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    let (mut group, secret) =
        restore_for_commit(state_store, secure_store, scope, authority, device_id)?;
    let base = state_store
        .mls_group_state_ref_for_scope(scope, group.group_id().as_str(), group.epoch())
        .map_err(MlsRuntimeError::Commit)?;
    if binding.base_group_state_ref() != Some(&base) {
        return Err(MlsRuntimeError::Commit(
            "durable MLS current differs from the installed private base".into(),
        ));
    }
    let envelope = group
        .self_update_commit_with_governance_binding(binding)
        .map_err(|error| MlsRuntimeError::Commit(error.to_string()))?;
    Ok(StagedMlsCommit {
        public_material: group
            .pending_public_group_state_bytes(&envelope, binding)
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
        envelope,
        staged_checkpoint: staged_checkpoint(&group, realm_id, &secret)?,
    })
}

/// Stage the removal of every leaf belonging to `targets`.
///
/// The removal set is decided locally from the group's own verified leaf
/// bindings: the client removes every leaf of every target actor, and the SDK
/// refuses a target with no leaf, so a partial rotation cannot be committed.
pub(crate) fn build_mls_remove_actors_commit_for_scope(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    effective_scope: &arkret_sdk::ScopeRef,
    authority: &AccountId,
    device_id: &DeviceId,
    frozen: &crate::mls::membership_removal::MembershipRemovalSnapshot,
) -> Result<(arkret_sdk::MlsMemberRemovalArtifacts, StagedMlsCommit), MlsRuntimeError> {
    frozen
        .ensure_current(state_store)
        .map_err(MlsRuntimeError::Commit)?;
    if &frozen.effective_scope != effective_scope {
        return Err(MlsRuntimeError::Commit(
            "MLS removal scope changed".to_owned(),
        ));
    }
    let realm_id = effective_scope
        .effective_scope_key()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?
        .to_owned();
    let (mut group, secret) = restore_for_commit(
        state_store,
        secure_store,
        effective_scope,
        authority,
        device_id,
    )?;
    if group.group_id().as_str() != frozen.mls_group_id || group.epoch() != frozen.epoch {
        return Err(MlsRuntimeError::Commit(
            "MLS removal base group or epoch changed".to_owned(),
        ));
    }
    let governance_binding = crate::mls::governance_proof::binding_for_transition(
        state_store,
        effective_scope,
        &group.group_id(),
        group.epoch(),
        group.epoch().saturating_add(1),
    )
    .map_err(MlsRuntimeError::Commit)?;
    let remove = group
        .remove_members_by_actor_with_governance_binding(&frozen.targets, &governance_binding)
        .map_err(|err| MlsRuntimeError::Commit(err.to_string()))?;
    let envelope = remove.commit.clone();
    let staged_checkpoint = staged_checkpoint(&group, &realm_id, &secret)?;
    Ok((
        remove,
        StagedMlsCommit {
            public_material: group
                .pending_public_group_state_bytes(&envelope, &governance_binding)
                .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
            envelope,
            staged_checkpoint,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_add_member_commit_with_binding(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    effective_scope: &arkret_sdk::ScopeRef,
    authority: &AccountId,
    device_id: &DeviceId,
    member_key_package: &arkret_sdk::MlsKeyPackageRecord,
    member_authority_hints: &[crate::mls::governance_proof::MlsLeafAuthorityHint],
    member_actor_id: Option<&arkret_sdk::ActorId>,
    pinned_binding: Option<&arkret_sdk::MlsGovernanceBindingPayload>,
) -> Result<(arkret_sdk::MlsMemberAdditionArtifacts, StagedMlsCommit), MlsRuntimeError> {
    let realm_id = effective_scope
        .effective_scope_key()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?
        .to_owned();
    let (mut group, secret) = restore_for_commit(
        state_store,
        secure_store,
        effective_scope,
        authority,
        device_id,
    )?;
    let next_epoch = group
        .epoch()
        .checked_add(1)
        .ok_or_else(|| MlsRuntimeError::Commit("MLS epoch overflow".into()))?;
    let governance_binding = match pinned_binding {
        Some(binding) => {
            binding
                .validate()
                .map_err(|error| MlsRuntimeError::Commit(error.to_string()))?;
            let base = state_store
                .mls_group_state_ref_for_scope(effective_scope, &group.group_id(), group.epoch())
                .map_err(MlsRuntimeError::Commit)?;
            if binding.effective_scope() != effective_scope
                || binding.previous_epoch() != group.epoch()
                || binding.next_epoch() != next_epoch
                || binding.base_group_state_ref() != Some(&base)
            {
                return Err(MlsRuntimeError::Commit(
                    "MLS Add binding differs from its exact private base".into(),
                ));
            }
            binding.clone()
        }
        None => crate::mls::governance_proof::binding_for_transition(
            state_store,
            effective_scope,
            &group.group_id(),
            group.epoch(),
            next_epoch,
        )
        .map_err(MlsRuntimeError::Commit)?,
    };
    // Repair the exact endpoint, or replace an Agent's retired runtime in the
    // same group. Different human devices remain independent member leaves.
    let replacement_actor = if matches!(effective_scope, arkret_sdk::ScopeRef::Realm { .. })
        && state_store.realm_collaboration_role(&realm_id)
            == Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
    {
        member_actor_id
            .map(|actor| {
                group.member_endpoint_replacement_actor(&member_key_package.endpoint, actor)
            })
            .transpose()
            .map_err(|err| MlsRuntimeError::Commit(err.to_string()))?
            .flatten()
    } else {
        None
    };
    let add = if let Some(actor) = replacement_actor {
        group.replace_member_endpoint(member_key_package, &actor, Some(&governance_binding))
    } else {
        group.add_member_with_governance_binding(member_key_package, &governance_binding)
    }
    .map_err(|err| MlsRuntimeError::Commit(err.to_string()))?;
    let staged_checkpoint = staged_checkpoint(&group, &realm_id, &secret)?;
    // The added leaf only becomes attributable once the accepted Commit is
    // merged, so the attribution inputs are validated here and reapplied by the
    // install path.
    if member_authority_hints.is_empty() {
        return Err(MlsRuntimeError::Commit(
            "MLS Add requires verified claim evidence for the added leaf".to_owned(),
        ));
    }
    let envelope = add.commit.clone();
    Ok((
        add,
        StagedMlsCommit {
            public_material: group
                .pending_public_group_state_bytes(&envelope, &governance_binding)
                .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
            envelope,
            staged_checkpoint,
        },
    ))
}

/// Non-send (idle / receive-only) trigger of the self-preservation Commit.
///
/// Gated by the same two conditions the send path uses:
///
/// 1. [`should_force_epoch_advance`] — the epoch is over the floor, with the normative
///    pending-commit suppression already folded in;
/// 2. [`idle_self_update_jitter_passed`] — this member's deterministic member-order jitter slot has
///    opened.
///
/// Returns `Ok(None)` when not yet due, which is the common case.
pub fn build_idle_self_update_commit(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    realm_id: &str,
    authority: &AccountId,
    actor_id: &str,
    device_id: &DeviceId,
    now: arkret_canonical::Timestamp,
) -> Result<Option<StagedMlsCommit>, MlsRuntimeError> {
    super::validate_realm_projection(state_store, realm_id)?;
    let snapshot = state_store
        .mls_checkpoint_for(realm_id)
        .ok_or(MlsRuntimeError::MissingWelcome)?;
    if !should_force_epoch_advance(
        snapshot.epoch_started_at,
        now,
        snapshot.app_messages_observed,
        state_store.realm_has_pending_mls_binding(realm_id),
    ) {
        return Ok(None);
    }
    if !idle_self_update_jitter_passed(
        &snapshot.group_id,
        snapshot.epoch,
        actor_id,
        snapshot.epoch_started_at,
        now,
    ) {
        return Ok(None);
    }
    let effective_scope = scope_for(realm_id, None)?;
    let (mut group, secret) = restore_for_commit(
        state_store,
        secure_store,
        &effective_scope,
        authority,
        device_id,
    )?;
    if group.has_pending_commit() {
        return Ok(None);
    }
    let binding = crate::mls::governance_proof::binding_for_transition(
        state_store,
        &effective_scope,
        group.group_id().as_str(),
        group.epoch(),
        group
            .epoch()
            .checked_add(1)
            .ok_or_else(|| MlsRuntimeError::Commit("MLS epoch overflow".to_owned()))?,
    )
    .map_err(MlsRuntimeError::Commit)?;
    let envelope = group
        .self_update_commit_with_governance_binding(&binding)
        .map_err(|err| MlsRuntimeError::Commit(err.to_string()))?;
    // A forced epoch advance starts a fresh epoch, so the observed-message
    // counter resets: no application message has ridden the new epoch yet.
    let staged_checkpoint =
        staged_checkpoint(&group, realm_id, &secret)?.with_app_messages_observed(0);
    Ok(Some(StagedMlsCommit {
        public_material: group
            .pending_public_group_state_bytes(&envelope, &binding)
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
        envelope,
        staged_checkpoint,
    }))
}

/// Stage a Sidecar or Call roster repair on its exact accepted private base. Removing
/// leaf indices preserves other authorized endpoints of the same full Actor.
/// An empty removal set is a roster-preserving authority-binding refresh.
pub(crate) fn build_endpoint_reconciliation_commit_with_binding(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn SecureKeyStore,
    scope: &arkret_sdk::ScopeRef,
    authority: &AccountId,
    device: &DeviceId,
    removed_leaves: &[u32],
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
) -> Result<StagedMlsCommit, MlsRuntimeError> {
    let is_sidecar = matches!(scope, arkret_sdk::ScopeRef::Realm { realm_id } if state_store.verified_sidecar_inputs(realm_id.as_str()).is_ok());
    if binding.effective_scope() != scope
        || !is_sidecar
            && !(matches!(scope, arkret_sdk::ScopeRef::Call { .. }) && !removed_leaves.is_empty())
    {
        return Err(MlsRuntimeError::Commit(
            "MLS endpoint repair requires its native scope".into(),
        ));
    }
    binding
        .validate()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    let realm = scope
        .effective_scope_key()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    let (mut group, secret) =
        restore_for_commit(state_store, secure_store, scope, authority, device)?;
    let base = state_store
        .mls_group_state_ref_for_scope(scope, &group.group_id(), group.epoch())
        .map_err(MlsRuntimeError::Commit)?;
    if binding.effective_scope() != scope
        || binding
            .mls_group_id()
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?
            != group.group_id()
        || binding.previous_epoch() != group.epoch()
        || binding.next_epoch()
            != group
                .epoch()
                .checked_add(1)
                .ok_or_else(|| MlsRuntimeError::Commit("MLS epoch overflow".into()))?
        || binding.base_group_state_ref() != Some(&base)
    {
        return Err(MlsRuntimeError::Commit(
            "MLS endpoint repair binding differs from its exact private base".into(),
        ));
    }
    let author = arkret_sdk::ActorId::account(authority.clone());
    let endpoint = arkret_sdk::MlsEndpointIdentity::human_device(
        authority.principal_id.clone(),
        device.clone(),
    );
    if group
        .verified_leaf_bindings()
        .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?
        .iter()
        .any(|leaf| {
            leaf.actor_id == author
                && leaf.endpoint == endpoint
                && removed_leaves.contains(&leaf.leaf_index)
        })
    {
        return Err(MlsRuntimeError::Commit(
            "MLS endpoint repair cannot remove its author endpoint".into(),
        ));
    }
    let envelope = if removed_leaves.is_empty() {
        group.self_update_commit_with_governance_binding(binding)
    } else {
        group
            .remove_members_by_leaf_indices_with_governance_binding(removed_leaves, binding)
            .map(|result| result.commit)
    }
    .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?;
    Ok(StagedMlsCommit {
        public_material: group
            .pending_public_group_state_bytes(&envelope, binding)
            .map_err(|e| MlsRuntimeError::Commit(e.to_string()))?,
        envelope,
        staged_checkpoint: staged_checkpoint(&group, realm, &secret)?,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn call_commit_rejects_invalid_parent_before_child_checkpoint_lookup() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = crate::state::LocalStateStore::with_path(directory.path().join("client.json"));
    let event =
        |seed| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32]);
    let parent = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&event(81)),
    };
    store.install_read_receipt_current_for_test(parent.clone(), None);
    let authority = store.active_authority().unwrap();
    let scope =
        arkret_sdk::ScopeRef::call(parent, arkret_wire::CallId::from_event_id(&event(82))).unwrap();
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let device = &crate::test_support::committed_event::endpoint_anchor().device_id;
    assert!(matches!(
        restore_for_commit(&store, &secure, &scope, &authority, device),
        Err(MlsRuntimeError::Identity(message)) if message.contains("invalid Realm projection")
    ));
}
