//! Drag/drop command controller for optimistic board moves and retries.

use arkret_wire::event_kind_str;
use serde::Serialize;

use super::*;
// Imports the drag-and-drop helpers relied on while they lived in the
// monolithic `kanban/mod.rs`; re-added here after the structural split since
// the component-only parent no longer brings them into scope.
use super::{StrandPositionEffect, StrandPositionExpectation, strand_position_queue_key};
use crate::components::WriteState;
use crate::rank::RankError;
use crate::state::MoveSubmissionState;

/// Reconcile the actual API result into the holder-local operation record.
/// The enqueue owner has already retained the exact Event identity and queued
/// status. A retryable answer must leave that record intact, including a newer
/// acceptance the root queue worker may have consumed before this callback.
pub(super) fn reconcile_kanban_operation_submission(
    store: &mut LocalStateStore,
    operation_id: &str,
    result: &Result<crate::models::EventSubmissionProgress, crate::transport::auth::ApiCallError>,
) {
    let snapshot = store.load();
    let row = snapshot
        .raw_operations
        .iter()
        .find(|record| record.operation_id == operation_id);
    let retained_event = row
        .and_then(|record| record.payload.get("event_id").and_then(Value::as_str))
        .map(str::to_owned);
    if result.is_err() && retained_event.is_some() {
        // Once frozen, the durable queue owns the outcome. A late transport
        // error cannot supersede its receipt or release the write for retry.
        return;
    }
    match result {
        Ok(response) => {
            if response.status != garth::SendQueueStatus::Committed
                && (retained_event
                    .as_deref()
                    .is_some_and(|id| id != response.event_id)
                    || row
                        .and_then(|record| record.payload.get("write_state"))
                        .and_then(Value::as_str)
                        .is_some_and(|state| matches!(state, "accepted" | "committed" | "synced")))
            {
                return;
            }
            let exact_commit = response.commit.as_ref().is_some_and(|commit| {
                commit.event_ref.as_str() == response.event_id
                    && retained_event.as_deref() == Some(response.event_id.as_str())
            });
            let state_and_error = match response.status {
                garth::SendQueueStatus::Committed if exact_commit => ("accepted", None),
                garth::SendQueueStatus::Queued | garth::SendQueueStatus::Forwarding
                    if response.commit.is_none() =>
                {
                    return;
                }
                garth::SendQueueStatus::Rejected if response.commit.is_none() => {
                    ("rejected", response.rejection_reason_code.clone())
                }
                garth::SendQueueStatus::Failed if response.commit.is_none() => {
                    ("failed", response.rejection_reason_code.clone())
                }
                garth::SendQueueStatus::AwaitingConfirmation if response.commit.is_none() => {
                    ("unconfirmed", None)
                }
                garth::SendQueueStatus::Withdrawn | garth::SendQueueStatus::Cancelled
                    if response.commit.is_none() =>
                {
                    ("cancelled", None)
                }
                _ => (
                    "failed",
                    Some("submission result has no exact covering Commit".to_owned()),
                ),
            };
            if exact_commit
                && state_and_error.0 == "accepted"
                && let Some(commit) = response.commit.as_ref()
                && row.is_some_and(|row| {
                    raw_operation_kind_matches(&row.payload, event_kind_str::SPACE_CREATE)
                        && row
                            .payload
                            .pointer("/body/object/kind")
                            .and_then(Value::as_str)
                            == Some("list")
                })
            {
                store.record_card_display_commit(operation_id, commit);
            }
            store.update_raw_operation_write_state(
                operation_id,
                state_and_error.0,
                retained_event,
                state_and_error.1,
            );
        }
        Err(error) if crate::event_submit::is_durably_queued_error(error.inner()) => {}
        Err(error) => {
            store.update_raw_operation_write_state(
                operation_id,
                "failed",
                retained_event,
                Some(error.display()),
            );
        }
    }
}

/// Cancel only archive intents that never reached the durable enqueue owner.
/// Previously accepted, queued and rejected writes already carry their exact
/// Event identity and must retain their own outcome after a partial cascade.
pub(super) fn drop_unsubmitted_archive_operations(
    store: &mut LocalStateStore,
    operation_ids: &[String],
    error: &str,
) {
    let snapshot = store.load();
    for operation_id in operation_ids {
        let has_event = snapshot
            .raw_operations
            .iter()
            .find(|record| &record.operation_id == operation_id)
            .is_some_and(|record| {
                record
                    .payload
                    .get("event_id")
                    .and_then(Value::as_str)
                    .is_some()
            });
        if !has_event {
            store.update_raw_operation_write_state(
                operation_id,
                "dropped",
                None,
                Some(error.to_owned()),
            );
        }
    }
}

/// Closed set of operation bodies `submit_kanban_operation_event` enqueues:
/// board (container Space) creation and list patches (column order, rename).
///
/// Reading the erased payload back through its typed marker keeps the queued
/// record's `body` a closed discriminated shape instead of an open JSON map.
#[derive(Serialize)]
#[serde(untagged)]
enum QueuedSpaceOperationBody {
    Create(Box<arkret_sdk::SpaceCreatePayload>),
    Update(arkret_sdk::SpacePatchPayload),
}

/// Queued op-log record written by `submit_kanban_operation_event`; field
/// order matches the wire layout the previous `json!` literal produced.
#[derive(Serialize)]
struct QueuedSpaceOperationRecord<'a> {
    kind: arkret_sdk::EventKind,
    operation_id: &'a str,
    actor_id: &'a str,
    created_at: &'a str,
    write_state: &'static str,
    body: QueuedSpaceOperationBody,
    local_target_ref: &'a str,
}

fn queued_space_operation_body(
    operation: &crate::operation::LocalOperation,
) -> anyhow::Result<QueuedSpaceOperationBody> {
    Ok(match operation.kind() {
        arkret_sdk::EventKind::SpaceCreate => QueuedSpaceOperationBody::Create(Box::new(
            operation.typed_payload::<arkret_wire::event_spec::SpaceCreate>()?,
        )),
        arkret_sdk::EventKind::SpaceUpdate => QueuedSpaceOperationBody::Update(
            operation.typed_payload::<arkret_wire::event_spec::SpaceUpdate>()?,
        ),
        other => anyhow::bail!("unsupported queued space operation kind {}", other.as_str()),
    })
}

/// Queued op-log record written by `submit_kanban_card_create`.
///
/// `body` is the ONLY part of this row that ever reaches the wire, and it is
/// the typed `ak.strand.create` payload — which carries no placement. `cell`
/// and `effect` are holder-local columns of the durable op log: they name the
/// position cell this write is heading for and remember the column the user
/// dropped the card into, so the board can render the card during the round
/// trip and so the follow-up `ak.strand.move` has its target. Neither is ever
/// copied into a payload; `strand.schema.json` forbids `board_space_id` /
/// `list_space_id` / `rank` on a Strand, and placement has exactly one command
/// surface, `ak.strand.move` / `ak.strand.reorder`.
#[derive(Serialize)]
struct QueuedCardCreateRecord<'a> {
    kind: &'static str,
    operation_id: &'a str,
    actor_id: &'a str,
    created_at: String,
    cell: String,
    effect: serde_json::Value,
    wire_kind: &'a str,
    body: arkret_sdk::StrandCreatePayload,
    local_target_ref: &'a str,
    write_state: &'static str,
}

/// Closed set of lifecycle bodies: Space container archive/restore and
/// Strand archive/restore.
#[derive(Serialize)]
#[serde(untagged)]
enum QueuedLifecycleBody {
    Space(arkret_sdk::SpaceStateTransitionPayload),
    Strand(arkret_sdk::ObjectLifecyclePayload),
}

/// Queued op-log record written by the lifecycle dispatchers and the board
/// archive cascade.
#[derive(Serialize)]
struct QueuedLifecycleRecord<'a> {
    kind: arkret_sdk::EventKind,
    operation_id: &'a str,
    actor_id: &'a str,
    created_at: String,
    write_state: &'static str,
    body: QueuedLifecycleBody,
}

fn queued_lifecycle_record(
    event: &crate::operation::LocalOperation,
    actor_id: &str,
) -> anyhow::Result<serde_json::Value> {
    let body = match event.kind() {
        arkret_sdk::EventKind::SpaceArchive => QueuedLifecycleBody::Space(
            event.typed_payload::<arkret_wire::event_spec::SpaceArchive>()?,
        ),
        arkret_sdk::EventKind::SpaceRestore => QueuedLifecycleBody::Space(
            event.typed_payload::<arkret_wire::event_spec::SpaceRestore>()?,
        ),
        arkret_sdk::EventKind::StrandArchive => QueuedLifecycleBody::Strand(
            event.typed_payload::<arkret_wire::event_spec::StrandArchive>()?,
        ),
        arkret_sdk::EventKind::StrandRestore => QueuedLifecycleBody::Strand(
            event.typed_payload::<arkret_wire::event_spec::StrandRestore>()?,
        ),
        other => anyhow::bail!("unsupported lifecycle operation kind {}", other.as_str()),
    };
    let operation_id = event.local_operation_id().to_string();
    Ok(serde_json::to_value(QueuedLifecycleRecord {
        kind: event.kind().clone(),
        operation_id: &operation_id,
        actor_id,
        created_at: arkret_sdk::canonical::format_timestamp_canonical(event.created_at()),
        write_state: "queued",
        body,
    })?)
}

/// Closed set of bodies for a queued strand-position update.
#[derive(Serialize)]
#[serde(untagged)]
enum QueuedStrandPositionBody {
    Move(arkret_sdk::StrandMovePayload),
    Reorder(arkret_sdk::StrandReorderPayload),
}

/// Queued op-log record written by `submit_strand_position_move`.
#[derive(Serialize)]
struct QueuedStrandPositionRecord<'a> {
    kind: &'static str,
    move_id: &'a str,
    cell: String,
    board_space_id: &'a str,
    strand_id: &'a str,
    expected_position: serde_json::Value,
    target_position: serde_json::Value,
    body: QueuedStrandPositionBody,
    write_state: &'static str,
}

fn queued_strand_position_body(
    event: &crate::operation::LocalOperation,
    kind: &str,
) -> anyhow::Result<QueuedStrandPositionBody> {
    if kind == event_kind_str::STRAND_MOVE {
        Ok(QueuedStrandPositionBody::Move(
            event.typed_payload::<arkret_wire::event_spec::StrandMove>()?,
        ))
    } else if kind == event_kind_str::STRAND_REORDER {
        Ok(QueuedStrandPositionBody::Reorder(
            event.typed_payload::<arkret_wire::event_spec::StrandReorder>()?,
        ))
    } else {
        anyhow::bail!("unsupported strand position kind {kind}")
    }
}

/// Closed command accepted by the card-create boundary.
///
/// Keeping these fields typed prevents UI call sites from selecting an event
/// kind independently of the JSON body that the builder expects.
pub(super) struct KanbanCardCreateCommand {
    pub board_space_id: String,
    pub list_space_id: String,
    pub title: String,
    pub rank: String,
}

/// `(prev_rank, next_rank)` for a drop landing. `None` on either side
/// means the drop is at the start / end of the column.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct ColumnNeighbours {
    pub(super) prev_rank: Option<String>,
    pub(super) next_rank: Option<String>,
}

/// Build, sign, and submit an ordinary causal `ak.strand.move` or
/// `ak.strand.reorder` Event.
#[allow(clippy::too_many_arguments)]
pub(super) fn submit_strand_position_move(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    board_space_id: String,
    actor_id: String,
    strand_id: String,
    kind: &'static str,
    expected: StrandPositionExpectation,
    effect: StrandPositionEffect,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    if actor_id.trim().is_empty() {
        board_status.revise(|value| {
            let next = "sign in before moving cards".to_owned();
            *value = next;
        });
        return;
    }
    let expected_json = match &expected {
        StrandPositionExpectation::Initial => serde_json::Value::Null,
        StrandPositionExpectation::At {
            list_space_id,
            rank,
            ..
        } => {
            json!({"list_space_id": list_space_id, "rank": rank})
        }
    };
    let effect_json = match &effect {
        StrandPositionEffect::Clear => serde_json::Value::Null,
        StrandPositionEffect::SetPosition {
            list_space_id,
            rank,
        } => {
            json!({"list_space_id": list_space_id, "rank": rank})
        }
    };
    let envelope = match crate::operation::ak_ops::strand_position_update(
        &realm_id,
        &actor_id,
        kind,
        &board_space_id,
        &strand_id,
        expected_json.clone(),
        effect_json.clone(),
    ) {
        Ok(builder) => builder.build_sdk_event("inkson"),
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit {kind}: {err:#}");
                *value = next;
            });
            return;
        }
    };
    let event = match envelope {
        Ok(event) => event,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit {kind}: {err}");
                *value = next;
            });
            return;
        }
    };
    let move_id = event.local_operation_id().to_string();
    let cell_id = strand_position_queue_key(&board_space_id, &strand_id);
    let body = match queued_strand_position_body(&event, kind) {
        Ok(body) => body,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit {kind}: {err:#}");
                *value = next;
            });
            return;
        }
    };
    let record = match serde_json::to_value(QueuedStrandPositionRecord {
        kind,
        move_id: &move_id,
        cell: cell_id,
        board_space_id: &board_space_id,
        strand_id: &strand_id,
        expected_position: match &expected {
            StrandPositionExpectation::Initial => serde_json::Value::Null,
            StrandPositionExpectation::At {
                list_space_id,
                rank,
                ..
            } => json!({"list_space_id": list_space_id, "rank": rank}),
        },
        target_position: match &effect {
            StrandPositionEffect::Clear => serde_json::Value::Null,
            StrandPositionEffect::SetPosition {
                list_space_id,
                rank,
            } => json!({"list_space_id": list_space_id, "rank": rank}),
        },
        // Canonical move/reorder payload retained in the durable local op log.
        // The Board may use it as a discovery overlay, but canonical current
        // position always replaces its lossy arrival-ordered placement.
        body,
        write_state: "submitted",
    }) {
        Ok(record) => record,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit {kind}: {err}");
                *value = next;
            });
            return;
        }
    };
    // Install the display intent in the same input turn that releases the
    // pointer. The detached author and the current cell reconcile this row.
    state_store.write(|store| {
        store.upsert_outbound_draft(move_id.clone(), Some(realm_id.clone()), record)
    });
    let revision = state_store.revision();
    app.state_revision.revise(|value| *value = revision);
    board_status
        .0
        .revise(|notice| *notice = BoardNotice::Operation(move_id.clone()));
    let api_token = token.get();
    let move_for_track = move_id.clone();
    let kind_for_record = kind.to_owned();
    let realm_for_record = realm_id.clone();
    let submit_event = event;
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let submit_result = with_authed_api(&base_url, api_token, |api| async move {
                api.event_submitter()?.submit_sdk_event(&submit_event).await
            })
            .await;
            match submit_result {
                Ok(resp) => {
                    let submission_state = MoveSubmissionState::from_send_queue_status(resp.status);
                    // Only a committed Station outcome makes the ordinary Event
                    // durable. The canonical current result then decides whether
                    // it is the sole position winner or loses deterministically
                    // to another write.
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &move_for_track,
                            submission_state.slug(),
                            Some(resp.event_id.clone()),
                            resp.rejection_reason_code.clone(),
                        );
                        store.record_move_submission_with_event_id(
                            move_for_track.clone(),
                            Some(resp.event_id.clone()),
                            realm_for_record,
                            kind_for_record.clone(),
                            submission_state,
                            resp.rejection_reason_code,
                            None,
                        )
                    });
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {}
                Err(err) => {
                    let err_text = err.display();
                    let cas_conflict = err_text.contains("cas_conflict");
                    let card_state = if cas_conflict {
                        CardState::Conflict
                    } else {
                        CardState::SoftFailed
                    };
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &move_for_track,
                            card_state.data_state(),
                            None,
                            Some(err_text.to_string()),
                        )
                    });
                }
            }
        });
    };
}

#[cfg(test)]
mod board_archive_inventory_tests {
    use super::*;
    #[test]
    fn complete_inventory_includes_unrendered_cards_and_keeps_board_boundaries() {
        use crate::state::projection_views::{SpaceContainerProjectionView, StrandProjectionView};
        let space =
            |id: &str, kind: &str, parent: Option<&str>, state| SpaceContainerProjectionView {
                space_id: id.into(),
                realm_id: "realm".into(),
                kind: kind.into(),
                title: id.into(),
                state,
                rank: None,
                parent_space_id: parent.map(Into::into),
            };
        let spaces = vec![
            space("board", "board", None, arkret_wire::SpaceState::Active),
            space(
                "active",
                "list",
                Some("board"),
                arkret_wire::SpaceState::Active,
            ),
            space(
                "archived",
                "list",
                Some("board"),
                arkret_wire::SpaceState::Archived,
            ),
        ];
        let card = |id: &str, board: &str, list: &str, state: &str| {
            serde_json::from_value::<StrandProjectionView>(serde_json::json!({
            "strand_id":id,"realm_id":"realm","board_space_id":board,"list_space_id":list,"state":state,
        })).unwrap()
        };
        let mut cards = vec![
            card("offscreen", "board", "active", "active"),
            card("retained", "board", "archived", "active"),
            card("already-archived", "board", "active", "archived"),
            card("other-board", "elsewhere", "active", "active"),
        ];
        let (selected, lists) = full_board_archive_children("board", &spaces, &cards).unwrap();
        assert_eq!(selected, vec!["offscreen", "retained"]);
        assert_eq!(lists, vec!["active"]);
        cards.push(card("orphan", "board", "missing-list", "active"));
        assert!(full_board_archive_children("board", &spaces, &cards).is_err());
    }
}

mod dispatch;
#[cfg(test)]
use dispatch::full_board_archive_children;
pub(super) use dispatch::{
    dispatch_board_archive_cascade, dispatch_space_container_lifecycle, dispatch_strand_lifecycle,
    dispatch_strand_position_move, space_container_state_from_projection,
    strand_lifecycle_from_projection,
};

mod ordering;
pub(super) use ordering::{
    submit_column_rename, submit_kanban_card_create, submit_kanban_operation_event,
};
