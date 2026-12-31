use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::json_path_string;
use super::model::*;
use crate::operation::trim_realm_id;
use crate::state::{LocalStateStore, RawOperationRecord};
use crate::views::helpers::actor_display_label;
pub(super) use crate::views::member_display::{RealmMemberRow, realm_member_roster};

pub(super) fn card_member_is_current_account(row: &RealmMemberRow, principal_id: &str) -> bool {
    crate::mls_api_helpers::local_account_actor_id(principal_id)
        .is_ok_and(|own_actor| own_actor == row.actor_id)
}

pub(super) fn member_roster_realm_context(
    selected_realm_id: &str,
    projection_realm_id: &str,
    projection: Option<&Value>,
) -> String {
    let raw = projection
        .and_then(|body| {
            json_path_string(Some(body), &["realm_id"])
                .or_else(|| json_path_string(Some(body), &["summary", "realm_id"]))
        })
        .or_else(|| {
            let trimmed = projection_realm_id.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .unwrap_or_else(|| selected_realm_id.to_owned());
    trim_realm_id(&raw)
}

#[derive(Clone, Copy)]
pub(super) struct CardAuthorDisplayContext<'a> {
    pub realm_id: &'a str,
    pub member_rows: &'a [RealmMemberRow],
}

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct RealmRosterPagination {
    pub member_roster_entries_limited: bool,
    pub member_roster_entries_next_cursor: Option<String>,
}

#[cfg(test)]
impl RealmRosterPagination {
    pub fn from_projection(projection: Option<&Value>) -> Self {
        let Some(root) = projection else {
            return Self::default();
        };
        let limited = root
            .get("member_roster_entries_limited")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let cursor = root
            .get("member_roster_entries_next_cursor")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Self {
            member_roster_entries_limited: limited,
            member_roster_entries_next_cursor: cursor,
        }
    }
}

/// Collect a deduped list of actor IDs that have authored *any*
/// queued / accepted raw operation that targets the given strand id
/// (using the canonical target field for the operation kind). This
/// gives the "who's interacted with this Strand" list shown on the
/// sidebar's Participants tab even before the server returns a
/// canonical discussion-roster projection.
pub(super) fn strand_participant_ids(
    raw_operations: &[RawOperationRecord],
    strand_id: &str,
) -> Vec<String> {
    let strand_id = strand_id.trim();
    if strand_id.is_empty() {
        return Vec::new();
    }
    let mut actor_ids: BTreeSet<String> = BTreeSet::new();
    for op in raw_operations {
        let payload = &op.payload;
        let kind = json_path_string(Some(payload), &["kind"])
            .or_else(|| json_path_string(Some(payload), &["wire_kind"]));
        let body = payload.get("body").or_else(|| payload.get("payload"));
        let target = if matches!(
            kind.as_deref(),
            Some(
                arkret_wire::event_kind_str::STRAND_UPDATE
                    | arkret_wire::event_kind_str::STRAND_TRACKS_UPDATE
                    | arkret_wire::event_kind_str::STRAND_ARCHIVE
                    | arkret_wire::event_kind_str::STRAND_RESTORE
            )
        ) {
            if body.is_some_and(|body| body.get("target_ref").is_some()) {
                continue;
            }
            json_path_string(body, &["strand_id"])
        } else {
            json_path_string(body, &["strand_id"])
                .or_else(|| json_path_string(body, &["target_ref"]))
                .or_else(|| json_path_string(body, &["object", "id"]))
        };
        if target.as_deref() != Some(strand_id) {
            continue;
        }
        for actor in [
            payload.pointer("/body/actor_id"),
            payload.pointer("/body/sender_actor_id"),
            payload.pointer("/payload/actor_id"),
            payload.get("actor_id"),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(actor_id) = serde_json::from_value::<arkret_sdk::ActorId>(actor.clone())
                .ok()
                .map(|actor| actor.to_string())
            {
                actor_ids.insert(actor_id);
            }
        }
    }
    let mut out: Vec<String> = actor_ids.into_iter().collect();
    out.sort();
    out
}

pub(super) fn card_author_display_label(
    state_store: &LocalStateStore,
    author_context: Option<CardAuthorDisplayContext<'_>>,
    actor_id: &str,
) -> String {
    let actor_id = actor_id.trim();
    if actor_id.is_empty() {
        return "Unknown author".to_owned();
    }
    if let Some(label) = member_display_label_for_actor(state_store, author_context, actor_id) {
        return label;
    }
    actor_display_label(state_store, actor_id)
}

pub(super) fn member_display_label_for_actor(
    state_store: &LocalStateStore,
    author_context: Option<CardAuthorDisplayContext<'_>>,
    actor_id: &str,
) -> Option<String> {
    let actor_id = actor_id.trim();
    let context = author_context?;
    let realm_id = context.realm_id.trim();
    if actor_id.is_empty() || realm_id.is_empty() {
        return None;
    }
    let row = context
        .member_rows
        .iter()
        .find(|row| row.actor_id.to_string() == actor_id)
        .or_else(|| {
            // A display-only author may be recorded as a bare principal rather
            // than a full ActorId, but an ambiguous principal must never pick
            // an arbitrary Station's identity profile.
            let mut matches = context.member_rows.iter().filter(|row| {
                row.actor_id.signing_principal_id().map(|id| id.as_str()) == Some(actor_id)
                    || row
                        .subject_principal_id()
                        .is_some_and(|subject| subject == actor_id)
            });
            let row = matches.next()?;
            matches.next().is_none().then_some(row)
        })?;
    Some(crate::views::member_display::resolve_member_display(state_store, realm_id, row).label)
}

pub(super) fn bare_member_row(actor_id: arkret_sdk::ActorId) -> RealmMemberRow {
    RealmMemberRow {
        actor_id,
        membership: None,
        identity_event_ids: Vec::new(),
        member_display_state_digest: None,
        subject_account_id: None,
        handle_claims: Vec::new(),
        handle_claims_limited: false,
    }
}

pub(super) fn card_member_roster(store: &LocalStateStore, realm_id: &str) -> Vec<RealmMemberRow> {
    if store.current_product_cut_generation(realm_id).is_none() {
        return Vec::new();
    }
    // The optional display projection is not a membership source. Preserve
    // exact Actors from the installed complete cut; display resolution can
    // enrich each row independently without inventing account disclosure.
    store
        .complete_joined_member_hint_for_realm(realm_id)
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_iter()
        .map(|actor| {
            let mut row = bare_member_row(actor);
            row.membership = Some(arkret_sdk::sync::MemberRosterMembership::Join);
            row
        })
        .collect()
}

pub(super) fn board_assignee_labels(
    store: &LocalStateStore,
    realm: &str,
    actors: std::collections::BTreeSet<arkret_sdk::ActorId>,
) -> BTreeMap<arkret_sdk::ActorId, String> {
    if actors.is_empty() {
        return BTreeMap::new();
    }
    let members = card_member_roster(store, realm)
        .into_iter()
        .map(|row| (row.actor_id.clone(), row))
        .collect::<BTreeMap<_, _>>();
    let policies = crate::views::member_display::realm_handle_issuer_policies(store, realm);
    actors
        .into_iter()
        .map(|actor| {
            let label = if let Some(row) = members.get(&actor) {
                crate::views::member_display::resolve_member_display_with_policies(
                    store, realm, row, &policies,
                )
                .label
            } else {
                assignee_label_for_actor(store, realm, &[], &actor)
            };
            (actor, label)
        })
        .collect()
}

pub(super) fn assignment_picker_roster(
    member_rows: &[RealmMemberRow],
    card: &KanbanCard,
) -> Vec<RealmMemberRow> {
    let mut rows = BTreeMap::<arkret_sdk::ActorId, RealmMemberRow>::new();
    for row in member_rows {
        rows.entry(row.actor_id.clone())
            .or_insert_with(|| row.clone());
    }
    for actor_id in card_assigned_actor_ids(card) {
        rows.entry(actor_id.clone())
            .or_insert_with(|| bare_member_row(actor_id));
    }
    rows.into_values().collect()
}

pub(super) fn assignee_label_for_actor(
    state_store: &LocalStateStore,
    realm_context: &str,
    member_rows: &[RealmMemberRow],
    actor_id: &arkret_sdk::ActorId,
) -> String {
    member_rows
        .iter()
        .find(|row| &row.actor_id == actor_id)
        .map(|row| {
            crate::views::member_display::resolve_member_display(state_store, realm_context, row)
                .label
        })
        .unwrap_or_else(|| {
            actor_display_label(state_store, &crate::models::actor_presentation_id(actor_id))
        })
}

pub(super) fn assignee_filter_matches(filter: &str, label: &str, actor_id: &str) -> bool {
    let filter = filter.trim().to_lowercase();
    if filter.is_empty() {
        return true;
    }
    label.to_lowercase().contains(&filter) || actor_id.to_lowercase().contains(&filter)
}
