//! Pure derivations behind the Realm admin panel.
//!
//! Governance failure hints, the security-health state, the verified Station
//! delegation-root basis used by capability grants, and metadata editor
//! reconciliation. The reconciliation in particular used to run inline between the panel's
//! `use_signal` declarations and its `rsx!`, writing Signals mid-render; it
//! now returns the writes it wants instead of performing them, which is what
//! makes it assertable.

use super::*;

pub(super) const VERIFIED_AUTHORITY_ROOT_UNAVAILABLE: &str = "verified governing Station authority-root current is unavailable; sync it before authoring this governance Event";

pub(super) fn capability_requires_write_fields(action: &str) -> bool {
    arkret_schema::capability_action(action).is_some_and(|descriptor| {
        descriptor
            .required_constraints
            .contains(&"allowed_write_fields")
    })
}

/// Preserve the owner's explicit selection; no field or track is implied.
pub(super) fn capability_field_access(
    action: &str,
    field_paths: &str,
) -> Result<Option<arkret_sdk::GrantConstraint>, &'static str> {
    if !capability_requires_write_fields(action) {
        return Ok(None);
    }
    let mut fields = Vec::new();
    for path in field_paths
        .lines()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        if !fields.iter().any(|field| field == path) {
            fields.push(path.to_owned());
        }
    }
    if fields.is_empty() {
        return Err("realm_admin.write_fields_required");
    }
    let mut constraint = arkret_sdk::GrantConstraint::new(
        arkret_sdk::GrantConstraintKind::FieldAccess,
        arkret_sdk::GrantConstraintEffect::Allow,
    );
    constraint.allowed_write_fields = fields;
    Ok(Some(constraint))
}

/// Verified governing-Station authority root extracted from
/// `CurrentSelector::RealmAuthorityRoot` for the active controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerifiedGovernanceRoot {
    pub(super) authority_generation: u64,
    pub(super) authority_event_ref: arkret_sdk::EventId,
    pub(super) expected_commit_id: Option<arkret_sdk::StreamCommitId>,
}

/// Resolve the verified authority root for owner transfer / authority reset /
/// governance handoff. Fails closed whenever the root is missing, ambiguous,
/// invalid, or belongs to another controller.
pub(super) fn verified_governance_root(
    realm_id: &str,
    entries: &[arkret_wire::CurrentState],
    issuer: &arkret_sdk::AccountId,
) -> Result<VerifiedGovernanceRoot, &'static str> {
    let _realm: arkret_sdk::RealmId = realm_id
        .parse()
        .map_err(|_| VERIFIED_AUTHORITY_ROOT_UNAVAILABLE)?;
    let mut roots = entries.iter().filter_map(|entry| {
        let arkret_wire::CurrentState::Value {
            selector,
            value,
            revision,
            ..
        } = entry;
        matches!(selector, arkret_wire::CurrentSelector::RealmAuthorityRoot)
            .then_some((value, revision))
    });
    let (value, revision) = roots.next().ok_or(VERIFIED_AUTHORITY_ROOT_UNAVAILABLE)?;
    if roots.next().is_some() {
        return Err(VERIFIED_AUTHORITY_ROOT_UNAVAILABLE);
    }
    let root: arkret_wire::RealmAuthorityRootValue =
        serde_json::from_value(value.clone()).map_err(|_| VERIFIED_AUTHORITY_ROOT_UNAVAILABLE)?;
    if root.validate().is_err()
        || root.controller_actor_id != arkret_sdk::ActorId::account(issuer.clone())
    {
        return Err(VERIFIED_AUTHORITY_ROOT_UNAVAILABLE);
    }
    Ok(VerifiedGovernanceRoot {
        authority_generation: root.authority_generation,
        authority_event_ref: root.authority_event_ref,
        expected_commit_id: Some(revision.commit_id.clone()),
    })
}

/// Validate all preconditions for `ak.realm.owner.transfer` before signing:
/// - verified authority root
/// - successor is a joined member and distinct from current controller
/// - non-empty, schema-valid `DetachedObjectSignature` acceptance proof
pub(super) fn build_verified_owner_transfer_payload(
    realm_id: &str,
    root: &VerifiedGovernanceRoot,
    current_controller: &arkret_sdk::AccountId,
    successor_raw: &str,
    joined_members: &std::collections::BTreeSet<arkret_sdk::ActorId>,
    acceptance_proof_json: &str,
) -> Result<(arkret_sdk::RealmId, arkret_sdk::RealmOwnerTransferPayload), String> {
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned()).map_err(|e| e.to_string())?;
    let successor: arkret_sdk::ActorId = serde_json::from_str(successor_raw.trim())
        .or_else(|_| {
            crate::mls_api_helpers::account_id_from_selector(successor_raw.trim())
                .map(arkret_sdk::ActorId::account)
                .ok_or_else(|| "Successor must be a complete joined ActorId.".to_owned())
        })
        .map_err(|_| "Successor must be a complete joined ActorId.".to_owned())?;
    if successor == arkret_sdk::ActorId::account(current_controller.clone()) {
        return Err("Successor must be a different joined member.".to_owned());
    }
    if !joined_members.contains(&successor) {
        return Err("Successor must already be a joined member of this Realm.".to_owned());
    }
    let trimmed_proof = acceptance_proof_json.trim();
    if trimmed_proof.is_empty() {
        return Err("Successor acceptance proof JSON is required.".to_owned());
    }
    let successor_acceptance: arkret_sdk::DetachedObjectSignature =
        serde_json::from_str(trimmed_proof)
            .map_err(|_| "Invalid successor acceptance proof JSON.".to_owned())?;
    Ok((
        realm,
        arkret_sdk::RealmOwnerTransferPayload {
            expected_commit_id: root.expected_commit_id.clone(),
            patch: arkret_sdk::RealmOwnerTransferPatch {
                controller_actor_id: successor,
            },
            successor_acceptance,
        },
    ))
}

/// Validate §8.1–8.2 governance-station handoff eligibility before freezing:
/// Human PCR, Agent PCR, Direct, personal Sidecar, and unverified Realms are
/// rejected outright.
pub(super) fn validate_governance_handoff_eligibility(
    is_pcr: bool,
    is_direct: bool,
    is_sidecar: bool,
    has_verified_root: bool,
    target_station_raw: &str,
) -> Result<arkret_sdk::DidCoreId, &'static str> {
    if is_pcr || is_direct || is_sidecar {
        return Err("Governance handoff is only allowed for ordinary collaboration Realms.");
    }
    if !has_verified_root {
        return Err(VERIFIED_AUTHORITY_ROOT_UNAVAILABLE);
    }
    arkret_sdk::DidCoreId::new(target_station_raw.trim().to_owned())
        .map_err(|_| "Target governance Station must be a valid DidCoreId.")
}

/// Read the installed, authority-verified root rather than the unrelated
/// governing-Station tenure. The current value retains its exact delegation
/// anchor across owner transfer and Station handoff, including after reset.
pub(super) fn capability_issuer_basis(
    realm_id: &str,
    entries: &[arkret_wire::CurrentState],
    issuer: &arkret_sdk::AccountId,
) -> Option<crate::operation::ak_ops::IssuerRealmAuthorityBasis> {
    let _realm: arkret_sdk::RealmId = realm_id.parse().ok()?;
    let mut roots = entries.iter().filter_map(|entry| {
        let arkret_wire::CurrentState::Value {
            selector, value, ..
        } = entry;
        matches!(selector, arkret_wire::CurrentSelector::RealmAuthorityRoot).then_some(value)
    });
    let root: arkret_wire::RealmAuthorityRootValue =
        serde_json::from_value(roots.next()?.clone()).ok()?;
    if roots.next().is_some()
        || root.validate().is_err()
        || root.controller_actor_id != arkret_sdk::ActorId::account(issuer.clone())
    {
        return None;
    }
    Some(crate::operation::ak_ops::IssuerRealmAuthorityBasis {
        authority_generation: root.authority_generation,
        authority_event_ref: root.authority_event_ref,
    })
}

/// Operator guidance for the known authority-root rejection reasons, appended
/// to the raw error in the status line. `None` for anything unrecognized.
#[cfg(test)]
pub(super) fn governance_failure_hint(error_text: &str) -> Option<&'static str> {
    if error_text.contains("realm_authority_root_conflict") {
        Some(
            "the authority root changed concurrently (security barrier) — wait for sync to \
             surface the new root and retry from the refreshed state",
        )
    } else if error_text.contains("realm_authority_controller_mismatch") {
        Some(
            "only the current root controller may submit this transition, and an owner-transfer \
             successor must be a joined member with a non-empty acceptance proof",
        )
    } else if error_text.contains("realm_authority_root_missing") {
        Some(
            "the governing Station has no current authority-root result for this Realm; \
             governance transitions are unavailable",
        )
    } else {
        None
    }
}

/// The one alert line the Security section leads with. A pending MLS binding
/// is the remaining local safety state; retired notary/Seal health is not
/// reconstructed from cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RealmSecurityHealth {
    pub(super) label: &'static str,
    pub(super) badge: &'static str,
    pub(super) next_step: &'static str,
    /// How many conditions are active, for the section badge.
    pub(super) alert_count: usize,
}

pub(super) fn realm_security_health(pending_mls_binding: bool) -> RealmSecurityHealth {
    let alert_count = usize::from(pending_mls_binding);
    let (label, badge, next_step) = if pending_mls_binding {
        (
            "Binding pending",
            "badge amber",
            "Wait for the encrypted update to finish, then retry if the alert remains.",
        )
    } else {
        ("No active alerts", "badge green", "No action needed.")
    };
    RealmSecurityHealth {
        label,
        badge,
        next_step,
        alert_count,
    }
}

/// The metadata editor fields as the panel currently holds them.
pub(super) struct MetadataEditorState<'a> {
    /// Subject the editors were last filled for.
    pub(super) loaded_for: &'a str,
    /// Canonical snapshot the editors were last reconciled against.
    pub(super) loaded_subject: Option<&'a MetadataSubject>,
    pub(super) title: &'a str,
    pub(super) summary: &'a str,
    pub(super) avatar_blob_ref: &'a str,
}

/// Writes the metadata editors want, rather than the writes themselves.
///
/// `None` means "leave this Signal alone". Returning the intent instead of
/// calling `set` is the whole point: the panel performed these writes in the
/// middle of its render, so no test could observe the decision separately from
/// mounting the component.
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct MetadataEditorPatch {
    pub(super) title: Option<String>,
    pub(super) summary: Option<String>,
    pub(super) avatar_blob_ref: Option<String>,
    pub(super) loaded_for: Option<String>,
    pub(super) loaded_subject: Option<MetadataSubject>,
}

/// Fill the editors on a subject change, and afterwards let a late-arriving
/// projection reach only the fields the operator has not touched.
///
/// A deep-linked Profile page can render before the account projection lands.
/// Reconciling each untouched editor against the *previous* canonical snapshot
/// is what lets the delayed value fill in without overwriting input already
/// typed over it.
pub(super) fn reconcile_metadata_editors(
    subject_id: &str,
    subject: &MetadataSubject,
    state: MetadataEditorState<'_>,
) -> MetadataEditorPatch {
    if state.loaded_for != subject_id {
        return MetadataEditorPatch {
            title: Some(subject.title.clone()),
            summary: Some(subject.summary.clone()),
            avatar_blob_ref: Some(subject.avatar_blob_ref.clone()),
            loaded_for: Some(subject_id.to_owned()),
            loaded_subject: Some(subject.clone()),
        };
    }
    if state.loaded_subject == Some(subject) {
        return MetadataEditorPatch::default();
    }
    let mut patch = MetadataEditorPatch {
        loaded_subject: Some(subject.clone()),
        ..MetadataEditorPatch::default()
    };
    let Some(previous) = state.loaded_subject else {
        return patch;
    };
    // Keep an outstanding draft bound to the revision it was edited against.
    // An untouched form or an exact echo of our save can follow the new row.
    let matches_editor = |value: &MetadataSubject| {
        state.title == value.title
            && state.summary == value.summary
            && state.avatar_blob_ref == value.avatar_blob_ref
    };
    let previous_had_values = !previous.title.is_empty()
        || !previous.summary.is_empty()
        || !previous.avatar_blob_ref.is_empty();
    let values_changed = previous.title != subject.title
        || previous.summary != subject.summary
        || previous.avatar_blob_ref != subject.avatar_blob_ref;
    if (previous.profile_basis.is_some() || (previous_had_values && values_changed))
        && previous.profile_basis != subject.profile_basis
        && !matches_editor(previous)
        && !matches_editor(subject)
    {
        return MetadataEditorPatch::default();
    }
    let reconciled_title = reconcile_editor_value(state.title, &previous.title, &subject.title);
    if reconciled_title != state.title {
        patch.title = Some(reconciled_title);
    }
    let reconciled_summary =
        reconcile_editor_value(state.summary, &previous.summary, &subject.summary);
    if reconciled_summary != state.summary {
        patch.summary = Some(reconciled_summary);
    }
    let reconciled_avatar = reconcile_editor_value(
        state.avatar_blob_ref,
        &previous.avatar_blob_ref,
        &subject.avatar_blob_ref,
    );
    if reconciled_avatar != state.avatar_blob_ref {
        patch.avatar_blob_ref = Some(reconciled_avatar);
    }
    patch
}

#[cfg(test)]
mod tests;
