//! Product reads over the typed current results of a Realm state snapshot.
//!
//! A current result is authority-signed: it carries the exact `StreamCommit`
//! revision it was computed at, so a presentation field derived from it never
//! has to be re-derived from Event ordering, and there is no Realm-global
//! position anywhere in this view.

use arkret_wire::{CurrentSelector, CurrentState, RealmId};
use serde_json::Value;

/// The current results a Realm view needs before it can render its own
/// identity and policy. Everything else is optional and rendered as it arrives.
pub(crate) const REQUIRED_REALM_SELECTORS: [CurrentSelector; 2] = [
    CurrentSelector::RealmProfile,
    CurrentSelector::RealmSettings,
];

fn selector_of(entry: &CurrentState) -> &CurrentSelector {
    let CurrentState::Value { selector, .. } = entry;
    selector
}

fn value_of(entry: &CurrentState) -> &Value {
    let CurrentState::Value { value, .. } = entry;
    value
}

fn entry_for<'a>(
    entries: &'a [CurrentState],
    selector: &CurrentSelector,
) -> Option<&'a CurrentState> {
    entries.iter().find(|entry| selector_of(entry) == selector)
}

pub(crate) fn realm_settings(entries: &[CurrentState]) -> Option<&Value> {
    entry_for(entries, &CurrentSelector::RealmSettings).map(value_of)
}

pub(crate) fn default_strand_id(realm: &Value) -> Option<arkret_sdk::StrandId> {
    arkret_sdk::StrandId::new(realm.get("default_strand_id")?.as_str()?).ok()
}

/// Grant IDs supporting a local hint. An empty set represents the verified
/// Realm owner. Missing material leaves the preview unknown.
pub(crate) fn local_authorization_preview(
    entries: &[CurrentState],
    actor: &arkret_wire::ActorId,
    action: &str,
    target: &arkret_wire::WireResourceSelector,
    now: arkret_canonical::Timestamp,
) -> Option<Vec<arkret_wire::GrantId>> {
    use arkret_models_kernel::governance::grant_constraint::{CapabilityGrant, IssuerAuthorityRef};
    use arkret_models_kernel::governance::operation_wire::PolicySetValue;
    use arkret_policy::grant_authority::{current_candidate_sources, current_subject_grants};
    use arkret_policy::grant_evaluation::{
        AuthorizationOperation, GrantEvaluation, OperationFacts,
    };
    use arkret_wire::{CapabilityActionId, PolicyKind, RealmAuthorityRootValue};

    let realm = target.realm_id.as_ref()?;
    let mut root = None;
    let mut grants = std::collections::BTreeMap::new();
    let mut policies = Vec::new();
    for CurrentState::Value {
        selector, value, ..
    } in entries
    {
        match selector {
            CurrentSelector::RealmAuthorityRoot => {
                let current: RealmAuthorityRootValue =
                    serde_json::from_value(value.clone()).ok()?;
                current.validate().ok()?;
                root = Some(current);
            }
            CurrentSelector::CapabilityGrant { grant_id } => {
                let grant: CapabilityGrant = serde_json::from_value(value.clone()).ok()?;
                if &grant.id != grant_id || grant.realm_id.as_ref() != Some(realm) {
                    return None;
                }
                grants.insert(grant.id.clone(), grant);
            }
            CurrentSelector::Policy { policy_id } => {
                let policy: PolicySetValue = serde_json::from_value(value.clone()).ok()?;
                if policy.policy_id() != policy_id {
                    return None;
                }
                if let PolicySetValue::Governance(policy) = policy {
                    if matches!(
                        policy.policy_kind,
                        PolicyKind::Access | PolicyKind::Moderation | PolicyKind::Retention
                    ) {
                        policies.push(*policy);
                    } else if matches!(policy.policy_kind, PolicyKind::Agent | PolicyKind::Applet) {
                        return None;
                    }
                }
            }
            CurrentSelector::PolicyAction { .. } => return None,
            _ => {}
        }
    }
    let root = root?;
    let current_root = |source: &IssuerAuthorityRef| {
        matches!(source,
        IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
        if realm_id == realm && *authority_event_ref == root.authority_event_ref && *authority_generation == root.authority_generation)
    };
    let candidates =
        current_subject_grants(actor, action, target, &grants, now, current_root).ok()?;
    for grant in &candidates {
        if !current_candidate_sources(grant, action, target, &grants, now, current_root)
            .ok()?
            .is_empty()
        {
            return None;
        }
    }
    let facts = OperationFacts::default();
    let operation = AuthorizationOperation {
        actor,
        actions: &[action],
        target,
        at: now,
        facts: &facts,
    };
    if !arkret_policy::signal_authorization::product_policies_allow(&policies, &operation) {
        return None;
    }
    let evaluation = arkret_policy::grant_evaluation::evaluate_grants(&operation, candidates);
    let matched = evaluation.unreserved();
    if !matched.is_empty() {
        return Some(matched.into_iter().map(|grant| grant.id.clone()).collect());
    }
    if matches!(evaluation, GrantEvaluation::Unnamed)
        && &root.controller_actor_id == actor
        && (action == CapabilityActionId::REALM_OWNER
            || arkret_policy::owner_may_author_action(action).ok()?)
    {
        return Some(Vec::new());
    }
    None
}

pub(crate) fn required_realm_values_ready(entries: &[CurrentState]) -> bool {
    if let Some(genesis) = entry_for(entries, &CurrentSelector::RealmGenesis)
        .map(value_of)
        .and_then(|value| serde_json::from_value::<arkret_sdk::RealmGenesis>(value.clone()).ok())
        && genesis.purpose == arkret_sdk::RealmPurpose::DirectConversation
    {
        // Direct founding has five Events and no editable profile/policy
        // baseline. Its closed genesis supplies the fixed policy instead.
        return genesis.validate().is_ok()
            && genesis.initial_join_rule == arkret_sdk::JoinRule::Closed
            && genesis.initial_history_access == arkret_sdk::HistoryAccess::SinceJoin
            && genesis.initial_discoverability == arkret_sdk::Discoverability::InviteOnly;
    }
    REQUIRED_REALM_SELECTORS
        .iter()
        .all(|selector| entry_for(entries, selector).is_some())
}

/// The typed current results of one Realm as the product reads them.
///
/// Host view only: the rows are read page by page from the durable current
/// index for the selected Realm and held in memory. It never reaches the wire
/// and is never persisted in the account blob.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RealmCurrentView {
    pub realm_id: String,
    pub entries: Vec<CurrentState>,
    /// Whether the rows were read at one complete verified cut of the durable
    /// index (installed baseline, every authorized stream covered, no pending
    /// refresh). Only such a view may answer a selector's absence.
    pub complete_cut: bool,
    /// Position covered by the installed Realm snapshot or baseline.
    pub realm_stream_position: Option<u64>,
    pub since_join_floor: Option<u64>,
}

/// Decode receipt delivery policy from the existing accepted current carriers.
/// Missing selectors are defaults only when a complete cut proves absence.
pub(crate) fn read_receipt_policy_from_current(
    scope: &arkret_sdk::ScopeRef,
    entries: &[CurrentState],
    complete_cut: bool,
) -> anyhow::Result<arkret_sdk::ReadReceiptPolicy> {
    let _realm = scope
        .realm_id()
        .ok_or_else(|| anyhow::anyhow!("receipt scope has no Realm"))?;
    anyhow::ensure!(
        complete_cut,
        "receipt policy requires a complete verified cut"
    );
    anyhow::ensure!(
        matches!(scope, arkret_sdk::ScopeRef::Realm { .. }),
        "unsupported receipt scope"
    );
    let selector = CurrentSelector::RealmSettings;
    let mut matching = entries
        .iter()
        .filter(|entry| selector_of(entry) == &selector);
    let policy = if let Some(CurrentState::Value { value, .. }) = matching.next() {
        anyhow::ensure!(
            matching.next().is_none(),
            "duplicate receipt-policy current"
        );
        let current: arkret_sdk::ReadReceiptPolicyPayload =
            serde_json::from_value(value["read_receipt_policy"].clone())?;
        current.validate()?;
        current.resolved()
    } else {
        arkret_sdk::ReadReceiptPolicy::default()
    };
    Ok(policy)
}

/// What an installed current view says about one scope's MLS activation.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ScopeMlsCurrent {
    /// The view carries the scope's accepted `mls_group`: the scope is
    /// irreversibly standard RFC 9420.
    Activated(arkret_wire::MlsGroupValue),
    /// The view is a complete verified cut without an `mls_group` for the
    /// scope: it has no accepted Genesis.
    NotActivated,
    /// No complete cut of the scope's Realm is installed; nothing is known.
    Unknown,
}

impl ScopeMlsCurrent {
    /// `Some(activated)` once known, `None` while unknown.
    pub(crate) fn activated(&self) -> Option<bool> {
        match self {
            Self::Activated(_) => Some(true),
            Self::NotActivated => Some(false),
            Self::Unknown => None,
        }
    }
}

impl RealmCurrentView {
    /// Read active members from the installed whole current value. Original
    /// ADD Events and historical epoch keys are deliberately not prerequisites.
    pub(crate) fn message_reactions(
        &self,
        message: &arkret_sdk::MessageId,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<Option<Vec<arkret_sdk::ReactionCurrentEntry>>> {
        anyhow::ensure!(
            scope
                .realm_id()
                .is_some_and(|id| id.as_str() == self.realm_id),
            "reaction target belongs to another Realm"
        );
        if !self.complete_cut {
            return Ok(None);
        }
        // The caller supplies a verified visible message. Recovery pages
        // carry its reaction set but never its message_revision row.
        let stream = arkret_sdk::StreamRef::from_scope(scope, scope.realm_id().cloned())?;
        if entry_for(
            &self.entries,
            &CurrentSelector::ObjectRedaction {
                target_ref: message.to_string(),
            },
        )
        .is_some()
        {
            return Ok(None);
        }
        let selector = CurrentSelector::MessageReactions {
            target_ref: message.to_string(),
        };
        let Some(CurrentState::Value {
            revision, value, ..
        }) = entry_for(&self.entries, &selector)
        else {
            return Ok(Some(Vec::new()));
        };
        let current: arkret_sdk::MessageReactionsCurrentValue =
            serde_json::from_value(value.clone())?;
        current.validate_for_target(message.as_str())?;
        for entry in current.entries() {
            anyhow::ensure!(
                entry.source.stream_ref == stream
                    && entry.source.stream_position <= revision.stream_position
                    && (entry.source.stream_position == revision.stream_position)
                        == (entry.source.commit_id == revision.commit_id),
                "reaction active source is outside its current row revision"
            );
        }
        // The tag is metadata. This cannot recover old encrypted emoji bytes
        // or authorize a target body below the readable floor.
        Ok(Some(current.into_entries()))
    }

    pub(crate) fn read_receipt_policy(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<arkret_sdk::ReadReceiptPolicy> {
        anyhow::ensure!(
            scope
                .realm_id()
                .is_some_and(|realm| realm.as_str() == self.realm_id),
            "receipt-policy view belongs to another Realm"
        );
        read_receipt_policy_from_current(scope, &self.entries, self.complete_cut)
    }

    fn into_call_view(self) -> Option<CallCurrentView> {
        if !self.complete_cut {
            return None;
        }
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: RealmId::new(self.realm_id).ok()?,
        };
        CallCurrentView::new(scope, self.entries).ok()
    }

    /// Only an authenticated complete cut can establish absence of the singleton.
    pub(crate) fn effective_schema_refs(&self) -> Option<Vec<arkret_sdk::SchemaId>> {
        if !self.complete_cut {
            return None;
        }
        let genesis: arkret_sdk::RealmGenesis = serde_json::from_value(
            value_of(entry_for(&self.entries, &CurrentSelector::RealmGenesis)?).clone(),
        )
        .ok()?;
        genesis.validate().ok()?;
        let mut rows = self
            .entries
            .iter()
            .filter(|row| selector_of(row) == &CurrentSelector::RealmSettings);
        let Some(row) = rows.next() else {
            return Some(vec![arkret_sdk::SchemaId::RealmV1]);
        };
        if rows.next().is_some() {
            return None;
        }
        Some(
            serde_json::from_value::<arkret_models_collaboration::events_payloads::RealmSettings>(
                value_of(row).clone(),
            )
            .ok()?
            .schema_refs,
        )
    }

    pub(crate) fn ready(&self) -> bool {
        self.complete_cut && required_realm_values_ready(&self.entries)
    }

    /// Validate that every scope-carrying row belongs to `realm_id`.
    pub(crate) fn new(
        realm_id: &str,
        entries: Vec<CurrentState>,
        complete_cut: bool,
    ) -> anyhow::Result<Self> {
        let realm = RealmId::new(realm_id.to_owned())?;
        for entry in &entries {
            if selector_of(entry) == &CurrentSelector::RealmSettings {
                serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::RealmSettings,
                >(value_of(entry).clone())?;
            }
            // Only the scope-carrying selectors can name another Realm at all;
            // the rest are Realm-singletons of the index region they came from.
            if let CurrentSelector::MlsGroup { scope_ref } = selector_of(entry) {
                anyhow::ensure!(
                    scope_ref.realm_id() == Some(&realm),
                    "current MLS group result belongs to another Realm"
                );
            }
        }
        Ok(Self {
            realm_id: realm.as_str().to_owned(),
            entries,
            complete_cut,
            realm_stream_position: None,
            since_join_floor: None,
        })
    }

    /// The MLS activation of `scope_ref` as this view knows it. An accepted
    /// row is positive evidence on its own, because activation is
    /// irreversible; its absence answers only on a complete cut.
    pub(crate) fn scope_mls_current(&self, scope_ref: &arkret_sdk::ScopeRef) -> ScopeMlsCurrent {
        let Some(entries) = scope_ref
            .realm_id()
            .and_then(|realm_id| self.entries_for(realm_id.as_str()))
        else {
            return ScopeMlsCurrent::Unknown;
        };
        match current_mls_group(entries, scope_ref) {
            Some(group) => ScopeMlsCurrent::Activated(group),
            None if self.complete_cut => ScopeMlsCurrent::NotActivated,
            None => ScopeMlsCurrent::Unknown,
        }
    }

    /// The rows of `realm_id`, or `None` when this view belongs to another
    /// Realm. `None` is "not installed", never an empty current set.
    pub(crate) fn entries_for(&self, realm_id: &str) -> Option<&[CurrentState]> {
        (self.realm_id == realm_id.trim()).then_some(self.entries.as_slice())
    }

    /// Reconciliation may infer absent members only from the complete
    /// authority-verified cut, never from a partial roster display page.
    pub(crate) fn complete_joined_members(
        &self,
    ) -> anyhow::Result<Option<std::collections::BTreeSet<arkret_sdk::ActorId>>> {
        if !self.complete_cut {
            return Ok(None);
        }
        let mut joined = std::collections::BTreeSet::new();
        for entry in &self.entries {
            if let CurrentState::Value {
                selector: CurrentSelector::MemberState { actor_id },
                value,
                ..
            } = entry
            {
                let state: arkret_wire::MemberStateValue = serde_json::from_value(value.clone())?;
                if state.membership == arkret_wire::MembershipState::Join {
                    joined.insert(actor_id.clone());
                }
            }
        }
        Ok(Some(joined))
    }
    pub(crate) fn complete_joined_members_for_scope(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<Option<std::collections::BTreeSet<arkret_sdk::ActorId>>> {
        if scope
            .realm_id()
            .is_none_or(|id| id.as_str() != self.realm_id)
            || !self.complete_cut
        {
            return Ok(None);
        }
        if !matches!(scope, arkret_sdk::ScopeRef::Realm { .. }) {
            return Ok(None);
        }
        self.complete_joined_members()
    }
}

/// A single verified parent cut, independent of project navigation.
pub(crate) struct CallCurrentView {
    pub(crate) scope: arkret_sdk::ScopeRef,
    pub(crate) entries: Vec<CurrentState>,
}
impl CallCurrentView {
    pub(crate) fn new(
        scope: arkret_sdk::ScopeRef,
        entries: Vec<CurrentState>,
    ) -> anyhow::Result<Self> {
        scope.validate_chat()?;
        let view = Self { scope, entries };
        if view.has_sidecar_entry() {
            view.sidecar()?;
        }
        Ok(view)
    }

    fn has_sidecar_entry(&self) -> bool {
        let arkret_sdk::ScopeRef::Realm { realm_id } = &self.scope else {
            return false;
        };
        entry_for(
            &self.entries,
            &CurrentSelector::Sidecar {
                realm_id: realm_id.clone(),
            },
        )
        .is_some()
    }

    pub(crate) fn sidecar(&self) -> anyhow::Result<arkret_sdk::Sidecar> {
        let arkret_sdk::ScopeRef::Realm { realm_id } = &self.scope else {
            anyhow::bail!("not a private cut")
        };
        let CurrentState::Value { value, .. } = entry_for(
            &self.entries,
            &CurrentSelector::Sidecar {
                realm_id: realm_id.clone(),
            },
        )
        .ok_or_else(|| anyhow::anyhow!("Sidecar current unavailable"))?;
        let sidecar: arkret_sdk::Sidecar = serde_json::from_value(value.clone())?;
        sidecar.validate_shape()?;
        anyhow::ensure!(
            sidecar.id == *realm_id
                && sidecar.state == arkret_models_collaboration::sidecar::SidecarState::Active,
            "Sidecar unavailable"
        );
        Ok(sidecar)
    }

    pub(crate) fn complete_joined_members_for_call(
        &self,
        scope: &arkret_sdk::ScopeRef,
        call_id: &arkret_sdk::CallId,
    ) -> anyhow::Result<Option<std::collections::BTreeSet<arkret_sdk::ActorId>>> {
        if scope != &self.scope {
            return Ok(None);
        }
        match scope {
            arkret_sdk::ScopeRef::Realm { .. } if self.has_sidecar_entry() => {
                let owner = self.sidecar()?.controller_account_id;
                let mut actors =
                    std::collections::BTreeSet::from([arkret_sdk::ActorId::account(owner)]);
                let Some(roster) = self.call_roster(call_id)? else {
                    return Ok(None);
                };
                actors.extend(roster.into_iter().map(|p| p.actor_id));
                Ok(Some(actors))
            }
            arkret_sdk::ScopeRef::Realm { realm_id } => RealmCurrentView {
                realm_id: realm_id.to_string(),
                entries: self.entries.clone(),
                complete_cut: true,
                realm_stream_position: None,
                since_join_floor: None,
            }
            .complete_joined_members(),
            _ => Ok(None),
        }
    }
    pub(crate) fn call_focus(
        &self,
        call: &arkret_sdk::CallId,
    ) -> anyhow::Result<Option<arkret_sdk::CallFocus>> {
        let _state = entry_for(
            &self.entries,
            &CurrentSelector::CallState {
                call_id: call.clone(),
            },
        )
        .ok_or_else(|| anyhow::anyhow!("accepted Call lifecycle is unavailable"))?;
        entry_for(
            &self.entries,
            &CurrentSelector::CallFocus {
                call_id: call.clone(),
            },
        )
        .map(|focus| {
            let CurrentState::Value { value, .. } = focus;
            Ok(serde_json::from_value(value.clone())?)
        })
        .transpose()
    }

    /// Consume complete effective entries and the exact last source from the
    /// accepted Snapshot. Raw Event history cannot establish this current.
    pub(crate) fn call_roster(
        &self,
        call: &arkret_sdk::CallId,
    ) -> anyhow::Result<Option<Vec<arkret_sdk::CallParticipant>>> {
        if entry_for(
            &self.entries,
            &CurrentSelector::CallState {
                call_id: call.clone(),
            },
        )
        .is_none()
        {
            return Ok(None);
        }
        self.call_roster_current(call)?
            .map(|roster| roster.effective_participants().map_err(anyhow::Error::from))
            .transpose()
            .map(|roster| Some(roster.unwrap_or_default()))
    }

    pub(crate) fn call_roster_current(
        &self,
        call: &arkret_sdk::CallId,
    ) -> anyhow::Result<
        Option<arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue>,
    > {
        Ok(
            garth::call_media_lease::current_roster(&self.scope, call, &self.entries)?
                .map(|(_, roster)| roster),
        )
    }

    pub(crate) fn media_service(
        &self,
    ) -> anyhow::Result<Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>>
    {
        let Some(CurrentState::Value { value, .. }) =
            entry_for(&self.entries, &CurrentSelector::RealmSettings)
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            matches!(self.scope, arkret_sdk::ScopeRef::Realm { .. }),
            "Media service current belongs to another stream"
        );
        Ok(serde_json::from_value(value["media_service"].clone())?)
    }
}

impl crate::state::LocalStateStore {
    // Local picker candidates only. Authoring rechecks the effective endpoint
    // and admission generation against a current encrypted SidecarView.
    pub(crate) fn confirmed_call_audience(&self, id: &str) -> Option<PrivateCallRoster> {
        self.live_sidecar_position(id)?;
        let sidecar = self.call_product_view(id)?.sidecar().ok()?;
        let (_, histories) = self.verified_sidecar_inputs(id).ok()?;
        let mut agents = std::collections::BTreeMap::new();
        for full in histories.get(id)?.iter().filter(|full| {
            full.event.kind == arkret_sdk::EventKind::SidecarPermissionSet
                && full.event.actor_id.as_account_id() == Some(&sidecar.controller_account_id)
                && full.event.executed_by.is_none()
        }) {
            let permission:arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload=serde_json::from_value(serde_json::json!(full.event.payload)).ok()?;
            permission.validate().ok()?;
            agents.insert(permission.agent_account_id.clone(), permission);
        }
        Some(PrivateCallRoster {
            controller_account_id: sidecar.controller_account_id.clone(),
            desired_agents: Some(agents.into_values().collect()),
        })
    }

    pub(crate) fn call_product_view(&self, id: &str) -> Option<CallCurrentView> {
        if self.current_reset_required() {
            return None;
        }
        let scope = crate::transport::media::call_scope::parent_scope(id).ok()?;
        if let Ok((snapshot, _)) = self.verified_sidecar_inputs(id) {
            let view = CallCurrentView::new(scope, snapshot.current_state_entries).ok()?;
            let sidecar = view.sidecar().ok()?;
            return (self.active_authority().as_ref() == Some(&sidecar.controller_account_id)
                && !self.realm_detail_invalidated(sidecar.source_realm_id.as_str()))
            .then_some(view);
        }
        if self.realm_detail_invalidated(id) {
            return None;
        }
        self.current_product_view()
            .filter(|view| view.realm_id == id)?
            .into_call_view()
    }
}

/// Write the presentation fields derived from the current Realm profile into a
/// stored Realm projection. Only the title and summary are copied; the typed
/// rows themselves stay in the index.
pub(crate) fn apply_profile_summary(
    projection: &mut Value,
    entries: &[CurrentState],
) -> anyhow::Result<()> {
    let Some(profile) = entry_for(entries, &CurrentSelector::RealmProfile)
        .map(value_of)
        .and_then(|value| serde_json::from_value::<arkret_sdk::RealmProfile>(value.clone()).ok())
    else {
        return Ok(());
    };
    let object = projection
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Realm projection must be an object"))?;
    let summary = object
        .entry("summary")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(summary) = summary.as_object_mut() {
        summary.insert("title".to_owned(), Value::String(profile.title));
        match profile.summary {
            Some(value) => {
                summary.insert("summary".to_owned(), Value::String(value));
            }
            None => {
                summary.remove("summary");
            }
        }
    }
    Ok(())
}

/// Chat discovery is a primary-track projection, not a test for an embedded
/// discussion surface. See strand-and-message.md §§4.5 and 9.4.6.
pub(crate) fn strand_is_chat(strand: &arkret_sdk::Strand) -> bool {
    strand.is_active_chat()
}

/// Decode the current Strand value the Station selected for `strand_id`.
pub(crate) fn current_strand(
    entries: &[CurrentState],
    strand_id: &arkret_sdk::StrandId,
) -> Option<arkret_sdk::Strand> {
    let selector = CurrentSelector::Strand {
        strand_id: strand_id.clone(),
    };
    entry_for(entries, &selector)
        .map(value_of)
        .and_then(|value| serde_json::from_value(value.clone()).ok())
}

/// The current MLS group of `scope_ref`, i.e. the evidence that this scope has
/// an accepted `ak.mls.genesis` and is therefore irreversibly encrypted.
pub(crate) fn current_mls_group(
    entries: &[CurrentState],
    scope_ref: &arkret_sdk::ScopeRef,
) -> Option<arkret_wire::MlsGroupValue> {
    let selector = CurrentSelector::MlsGroup {
        scope_ref: scope_ref.clone(),
    };
    entry_for(entries, &selector)
        .map(value_of)
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .filter(|group: &arkret_wire::MlsGroupValue| group.effective_scope == *scope_ref)
}

/// The Station-selected current `realm_settings.policy_components` value.
pub(crate) fn current_realm_policy_bundle_value(entries: &[CurrentState]) -> Option<Value> {
    entry_for(entries, &CurrentSelector::RealmSettings)
        .and_then(|entry| value_of(entry).get("policy_components"))
        .cloned()
}

#[cfg(test)]
mod tests;

pub(crate) struct PrivateCallRoster {
    pub controller_account_id: arkret_sdk::AccountId,
    pub desired_agents: Option<
        Vec<arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload>,
    >,
}
impl PrivateCallRoster {
    pub(crate) fn agents(
        &self,
    ) -> &[arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload] {
        self.desired_agents.as_deref().unwrap_or_default()
    }
}
