use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::model::*;
use crate::components::WriteState;
use crate::transport::auth::with_authed_api;
use crate::views::helpers::short_protocol_id;

#[derive(Clone)]
pub(super) enum CardAssignmentMutation {
    /// A new assignment. The Relation is named by `retype(create.event_id)`, so
    /// it has no id until the create is accepted: the optimistic row is keyed by
    /// the write's holder-local operation id until then.
    Create {
        actor_id: arkret_sdk::ActorId,
        operation: crate::operation::LocalOperation,
    },
    Replace {
        actor_id: arkret_sdk::ActorId,
        operation: crate::operation::LocalOperation,
    },
    /// Removing an existing assignment, which already has a Relation id.
    Tombstone {
        actor_id: arkret_sdk::ActorId,
        relation_id: String,
        operation: crate::operation::LocalOperation,
    },
}

impl CardAssignmentMutation {
    /// The Relation this mutation acts on, when it already exists.
    pub(super) fn relation_id(&self) -> Option<&str> {
        match self {
            Self::Create { .. } | Self::Replace { .. } => None,
            Self::Tombstone { relation_id, .. } => Some(relation_id),
        }
    }

    pub(super) fn actor_id(&self) -> &arkret_sdk::ActorId {
        match self {
            Self::Replace { actor_id, .. }
            | Self::Create { actor_id, .. }
            | Self::Tombstone { actor_id, .. } => actor_id,
        }
    }

    pub(super) fn operation(&self) -> &crate::operation::LocalOperation {
        match self {
            Self::Replace { operation, .. }
            | Self::Create { operation, .. }
            | Self::Tombstone { operation, .. } => operation,
        }
    }
}

/// Closed set of assignment bodies: a created or tombstoned assignee
/// Relation, read back through its typed marker payload so the queued
/// record's `body` stays a closed discriminated shape.
#[derive(Serialize)]
#[serde(untagged)]
enum QueuedAssignmentBody {
    Create(Box<arkret_sdk::RelationCreatePayload>),
    Replace(Box<arkret_models_collaboration::events_payloads::relation::RelationReplacePayload>),
    Tombstone(Box<arkret_sdk::RelationTombstonePayload>),
}

/// Queued op-log record for one card-assignee mutation; field order matches
/// the wire layout the previous `json!` literal produced.
#[derive(Serialize)]
struct QueuedAssignmentRecord<'a> {
    kind: arkret_sdk::EventKind,
    operation_id: &'a str,
    actor_id: arkret_sdk::ActorId,
    created_at: String,
    write_state: &'static str,
    body: QueuedAssignmentBody,
    assignment_strand_id: &'a str,
    assignment_actor_id: &'a arkret_sdk::ActorId,
    assignment_relation_id: String,
}

fn queued_assignment_body(
    mutation: &CardAssignmentMutation,
) -> anyhow::Result<QueuedAssignmentBody> {
    Ok(match mutation {
        CardAssignmentMutation::Replace { operation, .. } => QueuedAssignmentBody::Replace(
            Box::new(operation.typed_payload::<arkret_wire::event_spec::RelationReplace>()?),
        ),
        CardAssignmentMutation::Create { operation, .. } => QueuedAssignmentBody::Create(Box::new(
            operation.typed_payload::<arkret_wire::event_spec::RelationCreate>()?,
        )),
        CardAssignmentMutation::Tombstone { operation, .. } => QueuedAssignmentBody::Tombstone(
            Box::new(operation.typed_payload::<arkret_wire::event_spec::RelationTombstone>()?),
        ),
    })
}

pub(super) fn normalize_assignee_selection(
    selected_actor_ids: BTreeSet<arkret_sdk::ActorId>,
) -> Result<BTreeSet<arkret_sdk::ActorId>, String> {
    Ok(selected_actor_ids)
}

pub(super) fn card_assignment_mutations(
    realm_id: &str,
    actor_id: &str,
    current: &KanbanCard,
    selected_actor_ids: &BTreeSet<arkret_sdk::ActorId>,
    current_by_actor: &BTreeMap<arkret_sdk::ActorId, crate::event_submit::VerifiedRelationCurrent>,
) -> Result<Vec<CardAssignmentMutation>, String> {
    let current_actor_ids = card_assigned_actor_ids(current)
        .into_iter()
        .collect::<BTreeSet<_>>();

    let mut mutations = Vec::new();
    // `actor_id` (the acting user / event author, an principal_id) signs the
    // assignment events; `assignee_id` is the person being assigned/unassigned
    // and only appears as the relation target.
    // Pair the changed assignees in canonical order. Each pair is one atomic handover.
    let mut removed = current_actor_ids.difference(selected_actor_ids).peekable();
    let mut added = selected_actor_ids.difference(&current_actor_ids).peekable();
    while let (Some(&old), Some(&new)) = (removed.peek(), added.peek()) {
        let old_basis = current_by_actor
            .get(old)
            .ok_or("missing exact previous assignment")?;
        let new_basis = current_by_actor
            .get(new)
            .ok_or("missing exact new assignment")?;
        let operation = crate::operation::ak_ops::replace_assignee(
            realm_id,
            actor_id,
            &current.id,
            (old, old_basis),
            (new, new_basis),
        )
        .map_err(|err| format!("cannot build reassignment: {err:#}"))?
        .build_sdk_event("inkson")
        .map_err(|err| format!("cannot build reassignment event: {err}"))?;
        mutations.push(CardAssignmentMutation::Replace {
            actor_id: new.clone(),
            operation,
        });
        removed.next();
        added.next();
    }
    for assignee_id in removed {
        let current_basis = current_by_actor.get(assignee_id).ok_or_else(|| {
            format!(
                "assignment for {} lacks a verified exact current result",
                short_protocol_id(&crate::models::actor_presentation_id(&assignee_id))
            )
        })?;
        let operation = crate::operation::ak_ops::relation_tombstone_for_actor(
            realm_id,
            actor_id,
            "assigned_to",
            &current.id,
            assignee_id,
            current_basis,
        )
        .map_err(|err| format!("cannot build assigned_to tombstone: {err:#}"))?
        .build_sdk_event("inkson")
        .map_err(|err| format!("cannot build assigned_to tombstone event: {err}"))?;
        let relation_id = operation
            .typed_payload::<arkret_wire::event_spec::RelationTombstone>()
            .map_err(|err| format!("cannot read assigned_to tombstone payload: {err:#}"))?
            .relation_id
            .to_string();
        mutations.push(CardAssignmentMutation::Tombstone {
            actor_id: assignee_id.clone(),
            relation_id,
            operation,
        });
    }
    for assignee_id in added {
        let current_basis = current_by_actor.get(assignee_id).ok_or_else(|| {
            format!(
                "assignment for {} lacks a verified exact current result",
                short_protocol_id(&crate::models::actor_presentation_id(&assignee_id))
            )
        })?;
        let operation = crate::operation::ak_ops::relation_create_for_actor(
            realm_id,
            actor_id,
            "assigned_to",
            &current.id,
            assignee_id,
            current_basis,
        )
        .map_err(|err| format!("cannot build assigned_to relation: {err:#}"))?
        .build_sdk_event("inkson")
        .map_err(|err| format!("cannot build assigned_to relation event: {err}"))?;
        // The Relation id is derived from this create Event, not carried in the
        // payload (spec `zh/models/common-fields.md` section 6.0), so it exists
        // only once the Event is accepted.
        mutations.push(CardAssignmentMutation::Create {
            actor_id: assignee_id.clone(),
            operation,
        });
    }
    Ok(mutations)
}

async fn read_card_assignment_mutations(
    submitter: &crate::event_submit::EventSubmitter,
    realm_id: &str,
    actor_id: &str,
    current: &KanbanCard,
    selected_actor_ids: &BTreeSet<arkret_sdk::ActorId>,
) -> anyhow::Result<Vec<CardAssignmentMutation>> {
    let current_actor_ids = card_assigned_actor_ids(current)
        .into_iter()
        .collect::<BTreeSet<_>>();
    let changed_actor_ids = selected_actor_ids
        .symmetric_difference(&current_actor_ids)
        .cloned()
        .collect::<Vec<_>>();
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
    let mut current_by_actor = BTreeMap::new();
    for assignee_id in changed_actor_ids {
        let domain = crate::operation::ak_ops::relation_actor_domain(
            "assigned_to",
            &current.id,
            &assignee_id,
        )?;
        let exact = submitter
            .read_relation_current(realm.clone(), domain)
            .await?;
        current_by_actor.insert(assignee_id, exact);
    }
    card_assignment_mutations(
        realm_id,
        actor_id,
        current,
        selected_actor_ids,
        &current_by_actor,
    )
    .map_err(anyhow::Error::msg)
}

pub(super) fn assignment_relations_after_mutations(
    current: &KanbanCard,
    selected_actor_ids: &BTreeSet<arkret_sdk::ActorId>,
    mutations: &[CardAssignmentMutation],
) -> Vec<CardAssignedToRelation> {
    let tombstoned = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            CardAssignmentMutation::Tombstone { relation_id, .. } => Some(relation_id.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut relations = current
        .assigned_to_relations
        .iter()
        .filter(|relation| selected_actor_ids.contains(&relation.actor_id))
        .filter(|relation| !tombstoned.contains(relation.relation_id.trim()))
        .cloned()
        .collect::<Vec<_>>();
    for mutation in mutations {
        if let CardAssignmentMutation::Replace {
            actor_id,
            operation,
        }
        | CardAssignmentMutation::Create {
            actor_id,
            operation,
        } = mutation
            && selected_actor_ids.contains(actor_id)
        {
            // A pending create has no Relation id yet; the optimistic row is
            // keyed by the write's holder-local operation id until the accepted
            // Event names the Relation.
            relations.push(CardAssignedToRelation {
                relation_id: operation.local_operation_id().to_string(),
                actor_id: actor_id.clone(),
            });
        }
    }
    relations.sort_by(|left, right| {
        left.actor_id
            .cmp(&right.actor_id)
            .then(left.relation_id.cmp(&right.relation_id))
    });
    relations.dedup_by(|left, right| left.relation_id == right.relation_id);
    relations
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_card_assignees_update(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    current: KanbanCard,
    selected_actor_ids: BTreeSet<arkret_sdk::ActorId>,
    selected_card: Cage<Option<KanbanCard>>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
    assignee_edit_status: Cage<String>,
) -> bool {
    let selected_actor_ids = match normalize_assignee_selection(selected_actor_ids) {
        Ok(selected) => selected,
        Err(msg) => {
            assignee_edit_status.revise(|value| {
                let next = msg.clone();
                *value = next;
            });
            board_status.revise(|value| {
                let next = msg;
                *value = next;
            });
            return false;
        }
    };
    if actor_id.trim().is_empty() {
        let msg = "sign in before editing assignees".to_owned();
        assignee_edit_status.revise(|value| {
            let next = msg.clone();
            *value = next;
        });
        board_status.revise(|value| {
            let next = msg;
            *value = next;
        });
        return false;
    }
    if realm_id.trim().is_empty() {
        let msg = "select a Realm before editing assignees".to_owned();
        assignee_edit_status.revise(|value| {
            let next = msg.clone();
            *value = next;
        });
        board_status.revise(|value| {
            let next = msg;
            *value = next;
        });
        return false;
    }

    let current_actor_ids = card_assigned_actor_ids(&current)
        .into_iter()
        .collect::<BTreeSet<_>>();
    if current_actor_ids == selected_actor_ids {
        board_status.revise(|value| {
            let next = "No assignee changes to save".to_owned();
            *value = next;
        });
        assignee_edit_status.revise(|value| {
            let next = String::new();
            *value = next;
        });
        return true;
    }
    assignee_edit_status.revise(|value| {
        let next = "Saving...".to_owned();
        *value = next;
    });
    board_status.revise(|value| {
        let next = "Reading exact assignee state...".to_owned();
        *value = next;
    });
    let api_token = token.get();
    let strand_id = current.id.clone();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let read_realm_id = realm_id.clone();
            let read_actor_id = actor_id.clone();
            let read_current = current.clone();
            let read_selected = selected_actor_ids.clone();
            let mutations = match with_authed_api(&base_url, api_token.clone(), |api| async move {
                let submitter = api.event_submitter()?;
                read_card_assignment_mutations(
                    &submitter,
                    &read_realm_id,
                    &read_actor_id,
                    &read_current,
                    &read_selected,
                )
                .await
            })
            .await
            {
                Ok(mutations) => mutations,
                Err(err) => {
                    tracing::warn!(
                        error = %err.display_diagnostic(),
                        "exact assignee state read failed"
                    );
                    let msg = format!("cannot verify exact assignee state: {}", err.display());
                    assignee_edit_status.revise(|value| {
                        let next = msg.clone();
                        *value = next;
                    });
                    board_status.revise(|value| {
                        let next = msg;
                        *value = next;
                    });
                    return;
                }
            };

            let optimistic_relations =
                assignment_relations_after_mutations(&current, &selected_actor_ids, &mutations);
            let mut updated_card = current.clone();
            apply_card_assignment_projection(
                &mut updated_card,
                &selected_actor_ids,
                optimistic_relations,
                CardState::Queued,
            );
            selected_card.revise(|value| {
                let next = Some(updated_card);
                *value = next;
            });

            for mutation in &mutations {
                let operation = mutation.operation();
                let operation_id = operation.local_operation_id().to_string();
                let body = match queued_assignment_body(mutation) {
                    Ok(body) => body,
                    Err(err) => {
                        let msg = format!("cannot queue assignee operation: {err:#}");
                        assignee_edit_status.revise(|value| {
                            let next = msg.clone();
                            *value = next;
                        });
                        board_status.revise(|value| {
                            let next = msg;
                            *value = next;
                        });
                        return;
                    }
                };
                let record = match serde_json::to_value(QueuedAssignmentRecord {
                    kind: operation.kind().clone(),
                    operation_id: &operation_id,
                    actor_id: operation.actor_id().clone(),
                    created_at: arkret_sdk::canonical::format_timestamp_canonical(
                        operation.created_at(),
                    ),
                    write_state: "queued",
                    body,
                    assignment_strand_id: &current.id,
                    assignment_actor_id: mutation.actor_id(),
                    assignment_relation_id: mutation
                        .relation_id()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| operation.local_operation_id().to_string()),
                }) {
                    Ok(record) => record,
                    Err(err) => {
                        let msg = format!("cannot queue assignee operation: {err}");
                        assignee_edit_status.revise(|value| {
                            let next = msg.clone();
                            *value = next;
                        });
                        board_status.revise(|value| {
                            let next = msg;
                            *value = next;
                        });
                        return;
                    }
                };
                state_store.write(|store| {
                    store.enqueue_local_projection_command(
                        operation_id,
                        Some(realm_id.clone()),
                        record,
                    )
                });
            }

            let operation_count = mutations.len();
            board_status.revise(|value| {
                let next = format!(
                    "submitting {operation_count} assignee relation operation{}",
                    if operation_count == 1 { "" } else { "s" }
                );
                *value = next;
            });
            let mut has_queued = false;
            for mutation in mutations {
                let operation = mutation.operation().clone();
                let operation_id = operation.local_operation_id().to_string();
                let kind = operation.kind().as_str().to_owned();
                match with_authed_api(&base_url, api_token.clone(), |api| async move {
                    api.event_submitter()?.submit_sdk_event(&operation).await
                })
                .await
                {
                    Ok(resp) => {
                        state_store.write(|store| {
                            store.update_raw_operation_write_state(
                                &operation_id,
                                "accepted",
                                Some(resp.event_id.clone()),
                                None,
                            )
                        });
                    }
                    Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                        has_queued = true;
                    }
                    Err(err) => {
                        let err_text = err.display().to_string();
                        state_store.write(|store| {
                            store.update_raw_operation_write_state(
                                &operation_id,
                                "failed",
                                None,
                                Some(err_text.clone()),
                            )
                        });
                        let selected = selected_card.get().clone();
                        if let Some(mut card) = selected
                            && card.id == strand_id
                        {
                            card.state = CardState::SoftFailed;
                            selected_card.revise(|value| {
                                let next = Some(card);
                                *value = next;
                            });
                        }
                        assignee_edit_status.revise(|value| {
                            let next = format!("{kind} failed");
                            *value = next;
                        });
                        board_status.revise(|value| {
                            let next = format!("{kind} operation failed: {err_text}");
                            *value = next;
                        });
                        return;
                    }
                }
            }
            let selected = selected_card.get().clone();
            if let Some(mut card) = selected
                && card.id == strand_id
            {
                card.state = if has_queued {
                    CardState::Queued
                } else {
                    CardState::Accepted
                };
                selected_card.revise(|value| {
                    let next = Some(card);
                    *value = next;
                });
            }
            if has_queued {
                let status = WriteState::Queued.localized_explanation();
                assignee_edit_status.revise(|value| {
                    let next = status.clone();
                    *value = next;
                });
                board_status.revise(|value| {
                    let next = status;
                    *value = next;
                });
            } else {
                assignee_edit_status.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
                board_status.revise(|value| {
                    let next = "Assignees updated".to_owned();
                    *value = next;
                });
            }
        });
    };
    true
}
