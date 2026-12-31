//! Bounded local candidates. Every original is installed with its verified
//! Account frame, and is invisible until that frame's durable publication.
use arkret_sdk::{CommittedEventFullView, EventKind, MessageId};
use serde_json::Value;

use super::*;

impl super::super::LocalStateStore {
    pub(crate) fn search_session_matches(
        &self,
        account: &AccountId,
        device: &arkret_sdk::DeviceId,
    ) -> bool {
        self.search_session_valid_until(account, device, arkret_canonical::Timestamp::now())
            .is_some()
    }

    /// A displayed result cannot outlive any part of its current holder evidence.
    pub(crate) fn search_session_valid_until(
        &self,
        account: &AccountId,
        device: &arkret_sdk::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> Option<arkret_canonical::Timestamp> {
        self.search_valid_until_with_grant(account, device, now, None)
    }

    /// Native readers borrow the exact secure-store grant checked by their
    /// live SDK session. Reading never republishes credentials into account state.
    pub(crate) fn search_valid_until_with_grant(
        &self,
        account: &AccountId,
        device: &arkret_sdk::DeviceId,
        now: arkret_canonical::Timestamp,
        grant: Option<&crate::state::PersistedSessionGrant>,
    ) -> Option<arkret_canonical::Timestamp> {
        if self.active_authority().as_ref() != Some(account)
            || self.current_reset_required()
            || self.persist_error().is_some()
        {
            return None;
        }
        self.with_unoverlaid_account_fields(|state| {
            let grant = grant.or(state.session_grant.as_ref())?;
            let authority = state.device_authoring_authority.as_ref()?;
            let projection = &authority.device_projection;
            let expiry = grant.grant_expires_at?.min(projection.expires_at).min(
                projection
                    .authorization_window
                    .expires_at
                    .unwrap_or(projection.expires_at),
            );
            (grant.account_id == *account
                && grant.device_id == *device
                && authority.account_id == *account
                && authority.device_id == *device
                && crate::identity::device_directory::projection_observation_is_fresh(
                    projection, now,
                )
                && crate::identity::device_directory::projection_authorization_window_contains(
                    projection, now,
                )
                && expiry > now
                && crate::identity::authoring_generation::cached_principal_authoring_generation(
                    account,
                    device.as_str(),
                )
                .is_none_or(|generation| generation == authority.authoring_generation))
            .then_some(expiry)
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SearchRecord {
    // The source and exact scan head remain usable for old local records.
    // New records also bind the continuous run of fully disclosed commits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suffix_start: Option<arkret_sdk::StreamCommitId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovered: Option<(arkret_sdk::StreamCommitId, arkret_sdk::StreamCommitId)>,
    create: Option<CommittedEventFullView>,
    revision: Option<CommittedEventFullView>,
    redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redaction_stream: Option<arkret_sdk::StreamRef>,
}

// One versioned proof per stream, published atomically with search records.
// This never substitutes for a signed head, visibility or field evaluation.
#[derive(Serialize, Deserialize)]
struct SearchSuffix {
    start_position: u64,
    start: arkret_sdk::StreamCommitId,
    head: arkret_sdk::CommitStreamHead,
}

// Keep the existing boolean disclosure bytes and physical key. Event cropping
// is terminal for that exact signed source, unlike a temporary withheld read.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum SearchDisclosure {
    Withheld(bool),
    Disclosed {
        message: MessageId,
    },
    Redacted {
        source_stream_ref: arkret_sdk::StreamRef,
    },
}

pub(crate) struct SearchPage {
    pub rows: Vec<CommittedEventFullView>,
    pub sensitive:
        BTreeMap<arkret_wire::EventId, arkret_policy::grant_evaluation::SensitiveReadFields>,
    pub next: Option<String>,
    pub generation: u64,
    pub recheck_at: Option<arkret_canonical::Timestamp>,
}

#[derive(Debug)]
pub(crate) struct MemberReadGrantCut {
    grants: BTreeMap<arkret_wire::GrantId, arkret_sdk::CapabilityGrant>,
    root: Option<arkret_wire::RealmAuthorityRootValue>,
}

impl MemberReadGrantCut {
    pub(super) fn same_authority(&self, other: &Self) -> bool {
        self.root == other.root
            && self.grants.len() == other.grants.len()
            && self.grants.iter().all(|(id, grant)| {
                other.grants.get(id).is_some_and(|next| {
                    matches!((serde_json::to_value(grant), serde_json::to_value(next)),
                        (Ok(left), Ok(right)) if left == right)
                })
            })
    }

    pub(crate) fn has_sensitive_rules(&self) -> bool {
        self.grants.values().any(|grant| {
            grant
                .constraints
                .iter()
                .any(|rule| !rule.sensitive_fields.is_empty())
        })
    }

    fn fields(
        &self,
        actor: &arkret_wire::ActorId,
        full: &CommittedEventFullView,
        now: arkret_canonical::Timestamp,
        recheck_at: &mut Option<arkret_canonical::Timestamp>,
    ) -> anyhow::Result<arkret_policy::grant_evaluation::SensitiveReadFields> {
        use arkret_wire::{ResourceSelectorKind, WireResourceSelector};
        let realm = &full.event.require_realm_id()?;
        let mut message = WireResourceSelector::realm(realm.clone());
        message.kind = ResourceSelectorKind::Message;
        message.message_id = target(full)?;
        let mut event = WireResourceSelector::realm(realm.clone());
        event.kind = ResourceSelectorKind::Event;
        event.event_id = Some(full.event.event_id.clone());
        let mut targets = vec![event, message];
        use arkret_sdk::EventPayloadExt as _;
        let strand = match full.event.kind {
            EventKind::MessageCreate => {
                full.event
                    .typed_payload::<arkret_sdk::event_spec::MessageCreate>()?
                    .strand_id
            }
            EventKind::MessageRevise => {
                full.event
                    .typed_payload::<arkret_sdk::event_spec::MessageRevise>()?
                    .creation_context
                    .strand_id
            }
            _ => anyhow::bail!("search field projection requires a Message carrier"),
        };
        targets.push(WireResourceSelector::strand(realm.clone(), strand));
        self.fields_for_targets(actor, realm, targets, now, recheck_at)
    }

    pub(crate) fn fields_for_targets(
        &self,
        actor: &arkret_wire::ActorId,
        realm: &arkret_wire::RealmId,
        targets: Vec<arkret_wire::WireResourceSelector>,
        now: arkret_canonical::Timestamp,
        recheck_at: &mut Option<arkret_canonical::Timestamp>,
    ) -> anyhow::Result<arkret_policy::grant_evaluation::SensitiveReadFields> {
        use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
        use arkret_policy::grant_authority::{current_candidate_sources, current_subject_grants};
        use arkret_policy::grant_evaluation::{
            AuthorizationOperation, OperationFacts, SensitiveReadFields,
        };
        use arkret_wire::CapabilityActionId;
        let mut fields = SensitiveReadFields::default();
        if !self.has_sensitive_rules() {
            return Ok(fields);
        }
        let root = self
            .root
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("search grant authority root is missing"))?;
        let current = |source: &IssuerAuthorityRef| {
            matches!(source,
            IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
            if realm_id == realm && *authority_event_ref == root.authority_event_ref && *authority_generation == root.authority_generation)
        };
        for rule in self.grants.values().flat_map(|g| &g.constraints) {
            for at in [rule.not_before, rule.expires_at]
                .into_iter()
                .flatten()
                .filter(|at| *at > now)
            {
                *recheck_at = Some(recheck_at.map_or(at, |previous| previous.min(at)));
            }
        }
        let facts = OperationFacts::default();
        for target in targets {
            for action in [
                CapabilityActionId::EventRead,
                CapabilityActionId::ObjectReadContent,
                CapabilityActionId::ObjectReadMetadata,
                CapabilityActionId::StrandRead,
            ] {
                let action = action.as_str();
                let op = AuthorizationOperation {
                    actor,
                    actions: &[action],
                    target: &target,
                    at: now,
                    facts: &facts,
                };
                for grant in
                    current_subject_grants(actor, action, &target, &self.grants, now, current)?
                {
                    fields.include(grant, &op, action);
                    for parent in current_candidate_sources(
                        grant,
                        action,
                        &target,
                        &self.grants,
                        now,
                        current,
                    )? {
                        fields.include(parent, &op, action);
                    }
                }
            }
        }
        Ok(fields)
    }
}

fn target(full: &CommittedEventFullView) -> anyhow::Result<Option<MessageId>> {
    let event = &full.event;
    let message = match event.kind {
        EventKind::MessageCreate => MessageId::from_event_id(&event.event_id),
        EventKind::MessageRevise | EventKind::MessageRedact => {
            let id = event
                .payload
                .get("message_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("message control has no exact target"))?;
            MessageId::new(id.to_owned())?
        }
        _ => return Ok(None),
    };
    full.validate_shape()?;
    anyhow::ensure!(
        full.commit.event_ref == event.event_id
            && full.event.stream_ref().as_ref().ok() == Some(&full.commit.stream_ref)
            && full.commit.stream_ref == arkret_sdk::StreamRef::from_scope(&event.scope_ref, None)?,
        "search original and covering Commit disagree"
    );
    Ok(Some(message))
}

mod search_revision_is_current;
mod stage_recovered_search_rows;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests;
