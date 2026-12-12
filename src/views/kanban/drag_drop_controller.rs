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

pub(super) fn submit_kanban_operation_event(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    operation: crate::operation::LocalOperation,
    // R4: three-state security signal (see `kanban_plaintext_block_reason`).
    scope_security_encrypted: Option<bool>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    if !state_store.read(|store| store.realm_allows_spaces(&realm_id)) {
        board_status.revise(|value| {
            let next = crate::i18n::tr("kanban.direct_conversation_unavailable");
            *value = next;
        });
        return;
    }
    if let Some(reason) = kanban_plaintext_block_reason(scope_security_encrypted, &operation) {
        board_status.revise(|value| {
            let next = reason;
            *value = next;
        });
        return;
    }
    let Some(authority) = app
        .active_account
        .get()
        .as_ref()
        .map(|account| account.authority.clone())
    else {
        board_status.revise(|value| {
            let next = "active account authority is unavailable".to_owned();
            *value = next;
        });
        return;
    };
    let operation_id = operation.local_operation_id().to_string();
    let kind = operation.kind().as_str().to_owned();
    let actor_id = operation.actor_id().to_string();
    let created_at = arkret_sdk::canonical::format_timestamp_canonical(operation.created_at());
    let body = match queued_space_operation_body(&operation) {
        Ok(body) => body,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot queue {kind} operation: {err:#}");
                *value = next;
            });
            return;
        }
    };
    let is_board =
        matches!(&body, QueuedSpaceOperationBody::Create(create) if create.object.kind == "board");
    {
        let mut record = match serde_json::to_value(QueuedSpaceOperationRecord {
            kind: operation.kind().clone(),
            operation_id: &operation_id,
            actor_id: &actor_id,
            created_at: &created_at,
            write_state: if is_board { "optimistic" } else { "queued" },
            body,
            // A create names its object only once accepted, so until then the
            // record keys it by the write's holder-local handle.
            local_target_ref: operation.local_object_handle(),
        }) {
            Ok(record) => record,
            Err(err) => {
                board_status.revise(|value| {
                    let next = format!("cannot queue {kind} operation: {err}");
                    *value = next;
                });
                return;
            }
        };
        // The holder-local operation id is the durable retry key. Upsert it
        // instead of appending a second optimistic row so a failed create can
        // return to `queued` and be driven again without duplicating a Board.
        let started = state_store.write(|store| {
            if is_board
                && let Some(previous) = store
                    .load()
                    .raw_operations
                    .iter()
                    .find(|row| row.operation_id == operation_id)
            {
                if !PendingBoardStatus::from_payload(&previous.payload).is_retryable() {
                    return false;
                }
                // The explicit retry starts a fresh attempt of this draft. A
                // refused Event's id must not be inherited by the new request.
                if let Some(prior) = previous
                    .payload
                    .get("event_id")
                    .or_else(|| previous.payload.get("replaces_event_id"))
                {
                    record["replaces_event_id"] = prior.clone();
                }
                store.update_raw_operation_write_state(&operation_id, "optimistic", None, None);
            }
            store.upsert_outbound_draft(operation_id.clone(), Some(realm_id), record);
            true
        });
        if !started {
            return;
        }
    }
    board_status
        .0
        .revise(|notice| *notice = BoardNotice::Operation(operation_id.clone()));
    let api_token = token.get();
    let operation_id_for_status = operation_id.clone();
    let operation_id_for_reconcile = operation_id.clone();
    // Carry the governance handle into the application-owned write task.
    // Board creation can navigate immediately; the write owner and typed
    // reconciliation store survive that page while account retirement cancels
    // the task. No component-owned draft is read after the await.
    let submit_state_store = state_store.handle();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let result = with_authed_api(&base_url, api_token.clone(), |api| async move {
                api.event_submitter()?
                    .with_state_store(submit_state_store)
                    .with_authority(authority)
                    .submit_sdk_event(&operation)
                    .await
            })
            .await;
            state_store.write(|store| {
                reconcile_kanban_operation_submission(store, &operation_id_for_reconcile, &result)
            });
            match result {
                Ok(resp) => {
                    // `build_sdk_event` names an event-derived create from its
                    // draft Event id. Final authoring attaches producer proof
                    // fields and refreshes that content-bound id, so preserve the
                    // accepted id on the optimistic row. The projection uses it to
                    // migrate the temporary object id, and backfill can then merge
                    // the canonical Event into this row instead of appending a
                    // duplicate List/Board.
                    tracing::debug!(
                        operation_id = %short_protocol_id(&operation_id_for_status),
                        event_id = %short_protocol_id(&resp.event_id),
                        kind = %kind,
                        status = ?resp.status,
                        "detached kanban operation result reconciled"
                    );
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                    tracing::debug!(operation_id = %operation_id_for_reconcile, "kanban operation remains durably queued");
                }
                Err(err) => {
                    let error = err.display().to_string();
                    tracing::warn!(
                        operation_id = %short_protocol_id(&operation_id_for_status),
                        kind = %kind,
                        error,
                        "detached kanban operation failed"
                    );
                }
            }
        });
    };
}

/// Rename a list (column) by submitting a `ak.space.update` title patch.
/// The optimistic projection folds the patch into the `columns` memo, so the
/// new title renders immediately while the envelope is in flight
/// (design/kanban-baseline.md M1).
pub(super) fn submit_column_rename(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    column_id: String,
    title: String,
    // R4: three-state security signal (see `kanban_plaintext_block_reason`).
    scope_security_encrypted: Option<bool>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    let title = title.trim().to_owned();
    if title.is_empty() {
        return;
    }
    if actor_id.trim().is_empty() {
        board_status.revise(|value| {
            let next = "sign in before renaming lists".to_owned();
            *value = next;
        });
        return;
    }
    if realm_id.trim().is_empty() {
        board_status.revise(|value| {
            let next = "select a Realm before renaming lists".to_owned();
            *value = next;
        });
        return;
    }
    let op = match crate::operation::ak_ops::space_update_patch(
        &realm_id,
        &actor_id,
        &column_id,
        json!({ "title": title }),
    ) {
        Ok(builder) => match builder.build_sdk_event("inkson") {
            Ok(event) => event,
            Err(err) => {
                board_status.revise(|value| {
                    let next = format!("List rename failed: {err}");
                    *value = next;
                });
                return;
            }
        },
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("List rename failed: {err:#}");
                *value = next;
            });
            return;
        }
    };
    submit_kanban_operation_event(
        app.clone(),
        base_url,
        token,
        realm_id,
        op,
        scope_security_encrypted,
        state_store.clone(),
        board_status,
    );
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

/// Build and submit a card-create event.
pub(super) fn submit_kanban_card_create(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    command: KanbanCardCreateCommand,
    // R4: three-state security signal (see `kanban_plaintext_block_reason`).
    scope_security_encrypted: Option<bool>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) -> Option<crate::outbound_store::card_placement::CardPlacement> {
    let kind = event_kind_str::STRAND_CREATE;
    if actor_id.trim().is_empty() {
        board_status.revise(|value| {
            let next = "sign in before updating cards".to_owned();
            *value = next;
        });
        return None;
    }
    // realm-and-space.md §3.6 types the placement's List reference as
    // `id:space`. A List whose create has not been accepted yet is still keyed
    // by its holder-local operation handle, and that handle is not a Space id:
    // signing it into the envelope would put a fabricated reference on the
    // wire, which the server can only reject or store unreadably. Hold the
    // create until the List receipt lands, exactly as the add-list action holds
    // for the Board receipt.
    if arkret_sdk::SpaceId::new(command.board_space_id.as_str()).is_err()
        || arkret_sdk::SpaceId::new(command.list_space_id.as_str()).is_err()
    {
        board_status.revise(|value| {
            let next =
                "This list is still being created; add cards after server confirmation.".to_owned();
            *value = next;
        });
        return None;
    }
    if command.rank.is_empty()
        || command.rank.len() > 128
        || !command
            .rank
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
    {
        board_status.revise(|value| {
            let next = "cannot submit card: invalid position rank".to_owned();
            *value = next;
        });
        return None;
    }
    let envelope =
        crate::operation::ak_ops::kanban_card_strand_create(&realm_id, &actor_id, &command.title);
    let envelope = match envelope {
        Ok(builder) => builder.build_sdk_event("inkson"),
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit card update: {err:#}");
                *value = next;
            });
            return None;
        }
    };
    let event = match envelope {
        Ok(event) => event,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot submit card update: {err}");
                *value = next;
            });
            return None;
        }
    };
    if let Some(reason) = kanban_plaintext_block_reason(scope_security_encrypted, &event) {
        board_status.revise(|value| {
            let next = reason;
            *value = next;
        });
        return None;
    }
    let wire_kind = event.kind().as_str().to_owned();
    // A create names its Strand by `retype(event_id)` of the FINAL Event, which
    // does not exist yet. Until the receipt lands, the optimistic row is keyed
    // by the write's holder-local operation id; `event_derived_target_aliases`
    // migrates it to the accepted event-derived id.
    let subject = event.local_object_handle().to_owned();
    let cell_id = strand_position_queue_key(&command.board_space_id, &subject);
    // Holder-local `effect` (see [`QueuedCardCreateRecord`]): the intended
    // placement, kept beside the queued write so the board can show the card
    // before the follow-up `ak.strand.move` is authored. It is never serialized
    // into the create payload.
    let effect = json!({
        "board_space_id": command.board_space_id,
        "list_space_id": command.list_space_id,
        "title": command.title,
        "rank": command.rank,
        "strand_kind": "card",
        "strand_id": subject,
    });
    let op_id = event.local_operation_id().to_string();
    let body = match event.typed_payload::<arkret_wire::event_spec::StrandCreate>() {
        Ok(body) => body,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot queue card create: {err:#}");
                *value = next;
            });
            return None;
        }
    };
    let record = match serde_json::to_value(QueuedCardCreateRecord {
        kind,
        operation_id: &op_id,
        actor_id: &actor_id,
        created_at: arkret_sdk::canonical::format_timestamp_canonical(event.created_at()),
        cell: cell_id,
        effect,
        wire_kind: &wire_kind,
        body,
        // A create payload carries no object id, so the record has to say
        // which handle this write's object is keyed by until the accepted
        // Event names it.
        local_target_ref: &subject,
        write_state: "queued",
    }) {
        Ok(record) => record,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("cannot queue card create: {err}");
                *value = next;
            });
            return None;
        }
    };
    let api_token = token.get();
    let realm_for_record = realm_id.clone();
    let (board_space_id, list_space_id) = match (
        arkret_sdk::SpaceId::new(command.board_space_id),
        arkret_sdk::SpaceId::new(command.list_space_id),
    ) {
        (Ok(board), Ok(list)) => (board, list),
        (Err(error), _) | (_, Err(error)) => {
            board_status.revise(|value| {
                let next = error.to_string();
                *value = next;
            });
            return None;
        }
    };
    let placement = match crate::outbound_store::card_placement::CardPlacement::new(
        board_space_id,
        list_space_id,
        command.rank,
        op_id.clone(),
    ) {
        Ok(placement) => placement,
        Err(error) => {
            board_status.revise(|value| {
                let next = error.to_string();
                *value = next;
            });
            return None;
        }
    };
    // Persist the optimistic create before starting the request. The user can
    // open this card immediately, which changes the route and may unmount the
    // Kanban component before a component-scoped projector effect gets a turn.
    // A durable row is also the reconciliation target for the detached submit
    // task below, so neither projection nor receipt handling depends on the
    // lifetime of this event-handler scope.
    state_store
        .write(|store| store.upsert_outbound_draft(op_id.clone(), Some(realm_id.clone()), record));
    board_status
        .0
        .revise(|notice| *notice = BoardNotice::CardCreate(placement.clone()));
    let kind_for_record = kind.to_owned();
    let op_for_track = op_id.clone();
    let submitted_placement = placement.clone();
    let submit_event = event;
    // Opening the optimistic card changes `/board/<id>` to
    // `/board/<id>/task/<local-id>`. A normal `spawn` is owned by the current
    // Kanban scope and is cancelled when that route transition unmounts it. In
    // the failure window the POST can already be accepted while the response
    // is never reconciled, leaving the local UUID permanently queued. Keep the
    // request at the root and capture only the app-owned state store across the
    // await; component-owned Signals such as `board_status` must not cross this
    // lifetime boundary.
    let submit_state_store = state_store.handle();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let result = with_authed_api(&base_url, api_token.clone(), |api| async move {
                api.event_submitter()?
                    .with_state_store(submit_state_store)
                    .submit_card_create(&submit_event, submitted_placement)
                    .await
            })
            .await;
            match result {
                Ok(resp) => {
                    let state = MoveSubmissionState::from_send_queue_status(resp.status);
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &op_for_track,
                            state.slug(),
                            Some(resp.event_id.clone()),
                            resp.rejection_reason_code.clone(),
                        );
                        store.record_move_submission_with_event_id(
                            op_for_track.clone(),
                            Some(resp.event_id.clone()),
                            realm_for_record.clone(),
                            kind_for_record.clone(),
                            state,
                            resp.rejection_reason_code.clone(),
                            None,
                        )
                    });
                    if state != MoveSubmissionState::Effective {
                        tracing::debug!(
                            operation_id = %short_protocol_id(&op_for_track),
                            event_id = %short_protocol_id(&resp.event_id),
                            status = state.slug(),
                            "detached kanban card create has no committed outcome yet"
                        );
                        return;
                    }
                    tracing::debug!(
                        operation_id = %short_protocol_id(&op_for_track),
                        event_id = %short_protocol_id(&resp.event_id),
                        kind = %kind_for_record,
                        "detached kanban card create accepted"
                    );
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                    tracing::debug!(operation_id = %op_for_track, "card create remains durably queued");
                }
                Err(err) => {
                    let error = err.display().to_string();
                    tracing::warn!(
                        operation_id = %short_protocol_id(&op_for_track),
                        kind = %kind_for_record,
                        error,
                        "kanban submit failed; card quarantined",
                    );
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &op_for_track,
                            "quarantined",
                            None,
                            Some(error),
                        )
                    });
                }
            }
        });
    };
    Some(placement)
}

/// `(prev_rank, next_rank)` for a drop landing. `None` on either side
/// means the drop is at the start / end of the column.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct ColumnNeighbours {
    pub(super) prev_rank: Option<String>,
    pub(super) next_rank: Option<String>,
}

/// End-to-end handler for a drag-drop landing. Computes the new rank,
/// decides cross-list move vs in-list reorder, updates the local
/// pending state, and submits an Event whose causal refs cover the observed
/// deterministic position winner.
///
/// Placement follows `realm-and-space.md` §3.6.
///
/// - Cross-column drop ⇒ `ak.strand.move` Event kind.
/// - Same-column drop ⇒ `ak.strand.reorder`.
/// - Both address the same holder-local Board/Strand queue key. causal-register cell; the
///   difference is whether `effect.list_space_id` equals `expected.list_space_id`.
pub(super) fn dispatch_strand_position_move(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    board_space_id: String,
    actor_id: String,
    dragged: DraggedCard,
    target_column_id: String,
    neighbours: ColumnNeighbours,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    // Don't emit a Move when the drag and drop land on the same exact
    // position: same column, dragged card already sits between
    // `prev_rank` and `next_rank` because we'd be re-asserting its
    // existing rank. UX-wise this is what a user expects (no spurious
    // state mismatch ping).
    if dragged.from_column_id == target_column_id {
        let same_slot = neighbours.prev_rank.as_deref() == Some(dragged.from_rank.as_str())
            || neighbours.next_rank.as_deref() == Some(dragged.from_rank.as_str());
        if same_slot {
            return;
        }
    }
    let new_rank = match rank_for_drop(
        neighbours.prev_rank.as_deref(),
        neighbours.next_rank.as_deref(),
    ) {
        Ok(r) => r,
        Err(RankError::Exhausted) => {
            board_status.revise(|value|{let next="rank exhausted between neighbours — reorder a neighbouring card first, then retry"
                    .to_owned();*value=next;});
            return;
        }
        Err(other) => {
            board_status.revise(|value| {
                let next = format!("rank generation failed: {other}");
                *value = next;
            });
            return;
        }
    };
    // `submit_strand_position_move` appends the canonical move/reorder op to
    // `raw_operations`; the current position result remains authoritative, so
    // the UI does not claim a settled destination until sync observes it.
    // `expected_position` is the payload's own compare-and-swap guard: the
    // governance Station evaluates it against the Strand position it holds when
    // it assigns the Commit, so the producer only states what it observed.
    let expected =
        if dragged.from_column_id.trim().is_empty() || dragged.from_rank.trim().is_empty() {
            StrandPositionExpectation::Initial
        } else {
            StrandPositionExpectation::At {
                list_space_id: dragged.from_column_id.clone(),
                rank: dragged.from_rank.clone(),
            }
        };
    let effect = StrandPositionEffect::SetPosition {
        list_space_id: target_column_id.clone(),
        rank: new_rank.clone(),
    };
    let kind = if dragged.from_column_id == target_column_id {
        event_kind_str::STRAND_REORDER
    } else {
        event_kind_str::STRAND_MOVE
    };
    submit_strand_position_move(
        app.clone(),
        base_url,
        token,
        realm_id,
        board_space_id,
        actor_id,
        dragged.card_id,
        kind,
        expected,
        effect,
        state_store.clone(),
        board_status,
    );
}

/// Map the authoritative SDK projection lifecycle into the UI lifecycle.
pub(super) fn space_container_state_from_projection(
    state: &arkret_sdk::SpaceState,
) -> SpaceContainerLifecycleState {
    match state {
        arkret_sdk::SpaceState::Archived => SpaceContainerLifecycleState::Archived,
        arkret_sdk::SpaceState::Tombstoned => SpaceContainerLifecycleState::Tombstoned,
        arkret_sdk::SpaceState::Active => SpaceContainerLifecycleState::Active,
    }
}

/// Map the authoritative SDK projection lifecycle into the UI lifecycle.
pub(super) fn strand_lifecycle_from_projection(
    state: &arkret_sdk::ObjectState,
) -> StrandLifecycleState {
    match state {
        arkret_sdk::ObjectState::Archived => StrandLifecycleState::Archived,
        arkret_sdk::ObjectState::Redacted => StrandLifecycleState::Redacted,
        arkret_sdk::ObjectState::Active => StrandLifecycleState::Active,
    }
}

/// Dispatch a `ak.space.archive` or `ak.space.restore` operation against
/// the given list (container Space) and mark the local row pending while
/// the column's `SpaceContainerLifecycleState` in the UI signal. Spec:
/// `models/realm-and-space.md §4.4`. Coland's lifecycle
/// envelope validator and the SDK reducer's lifecycle guard
/// both enforce wire / state shape; this helper only handles the
/// submit + local pending projection. If the submit fails the local
/// state is rolled back to the prior value.
pub(super) fn dispatch_space_container_lifecycle(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    space_container_id: String,
    target: SpaceContainerLifecycleState,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    // Only Active <-> Archived are dispatchable; Tombstone is server-only.
    let builder = match target {
        SpaceContainerLifecycleState::Archived => {
            crate::operation::ak_ops::realm_archive(&realm_id, &actor_id, &space_container_id)
        }
        SpaceContainerLifecycleState::Active => {
            crate::operation::ak_ops::space_restore(&realm_id, &actor_id, &space_container_id)
        }
        SpaceContainerLifecycleState::Tombstoned => {
            board_status.revise(|value| {
                let next = "lifecycle update failed: tombstone is not dispatchable".to_owned();
                *value = next;
            });
            return;
        }
        SpaceContainerLifecycleState::Unavailable
        | SpaceContainerLifecycleState::PositionUnavailable => {
            board_status.revise(|value| {
                let next =
                    "lifecycle update failed: canonical Space state is unresolved".to_owned();
                *value = next;
            });
            return;
        }
    };
    let builder = match builder {
        Ok(builder) => builder,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("lifecycle update failed: {err}");
                *value = next;
            });
            return;
        }
    };
    let event = match builder.build_sdk_event("inkson") {
        Ok(event) => event,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("lifecycle update failed: {err}");
                *value = next;
            });
            return;
        }
    };
    let kind = event.kind().as_str().to_owned();
    let operation_id = event.local_operation_id().to_string();
    // Append the lifecycle op so the `columns` `use_memo` folds the optimistic
    // state immediately via `project_board` (`apply_space_*`). On submit
    // failure we mark the op `dropped`, which `raw_operation_allows_overlay`
    // excludes — reverting the optimistic flip without a direct signal write.
    let record = match queued_lifecycle_record(&event, &actor_id) {
        Ok(record) => record,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("lifecycle update failed: {err:#}");
                *value = next;
            });
            return;
        }
    };
    state_store.write(|store| {
        store.enqueue_local_projection_command(operation_id.clone(), Some(realm_id.clone()), record)
    });
    let base = base_url.clone();
    let api_token = token.get();
    let operation_id_for_track = operation_id.clone();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let result = with_authed_api(&base, api_token, |api| async move {
                api.event_submitter()?.submit_sdk_event(&event).await
            })
            .await;
            match result {
                Ok(resp) => {
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &operation_id_for_track,
                            "accepted",
                            Some(resp.event_id.clone()),
                            None,
                        );
                    });
                    board_status.revise(|value| {
                        let next = format!("{kind} accepted; list state = {target:?}");
                        *value = next;
                    });
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                    board_status.revise(|value| {
                        let next = WriteState::Queued.localized_explanation();
                        *value = next;
                    });
                }
                Err(err) => {
                    // Revert the optimistic flip by dropping the op from the log.
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &operation_id_for_track,
                            "dropped",
                            None,
                            Some(err.display().to_string()),
                        );
                    });
                    board_status.revise(|value| {
                        let next = format!("{kind} failed: {}", err.display());
                        *value = next;
                    });
                }
            }
        });
    };
}

/// Dispatch `ak.strand.archive` or `ak.strand.restore` for a card and
/// mark its `StrandLifecycleState` pending locally. Mirrors
/// `dispatch_space_container_lifecycle` but at the Strand object layer. Spec:
/// `strand-and-message.md §3`, `common-fields.md §5.1`. SDK reducer
/// enforces `state == archived` for restore (`strand_not_archived`) and
/// `state == active` for archive (`strand_not_active` — once SDK round
/// 10 lands; today only restore is reducer-enforced).
pub(super) fn dispatch_strand_lifecycle(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    strand_id: String,
    target: StrandLifecycleState,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    // Only Active <-> Archived are dispatchable; Redaction is server-only.
    let builder = match target {
        StrandLifecycleState::Archived => {
            crate::operation::ak_ops::strand_archive(&realm_id, &actor_id, &strand_id)
        }
        StrandLifecycleState::Active => {
            crate::operation::ak_ops::strand_restore(&realm_id, &actor_id, &strand_id)
        }
        StrandLifecycleState::Redacted | StrandLifecycleState::Unavailable => {
            board_status.revise(|value| {
                let next = "lifecycle update failed: target state is not dispatchable".to_owned();
                *value = next;
            });
            return;
        }
    };
    let event = match builder.and_then(|builder| builder.build_sdk_event("inkson")) {
        Ok(event) => event,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("lifecycle update failed: {err:#}");
                *value = next;
            });
            return;
        }
    };
    let kind = event.kind().as_str().to_owned();
    let operation_id = event.local_operation_id().to_string();
    // Append the lifecycle op so the `columns` `use_memo` folds the optimistic
    // flip via `project_board` (`ak.strand.archive` / `ak.strand.restore`). On
    // submit failure we mark it `dropped` to revert — no direct signal write.
    let record = match queued_lifecycle_record(&event, &actor_id) {
        Ok(record) => record,
        Err(err) => {
            board_status.revise(|value| {
                let next = format!("lifecycle update failed: {err:#}");
                *value = next;
            });
            return;
        }
    };
    state_store.write(|store| {
        store.enqueue_local_projection_command(operation_id.clone(), Some(realm_id.clone()), record)
    });
    let base = base_url.clone();
    let api_token = token.get();
    let operation_id_for_track = operation_id.clone();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let result = with_authed_api(&base, api_token, |api| async move {
                api.event_submitter()?.submit_sdk_event(&event).await
            })
            .await;
            match result {
                Ok(resp) => {
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &operation_id_for_track,
                            "accepted",
                            Some(resp.event_id.clone()),
                            None,
                        );
                    });
                    board_status.revise(|value| {
                        let next = format!("{kind} accepted; card lifecycle = {target:?}");
                        *value = next;
                    });
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                    board_status.revise(|value| {
                        let next = WriteState::Queued.localized_explanation();
                        *value = next;
                    });
                }
                Err(err) => {
                    state_store.write(|store| {
                        store.update_raw_operation_write_state(
                            &operation_id_for_track,
                            "dropped",
                            None,
                            Some(err.display().to_string()),
                        );
                    });
                    board_status.revise(|value| {
                        let next = format!("{kind} failed: {}", err.display());
                        *value = next;
                    });
                }
            }
        });
    };
}

/// Archive an entire board at end-of-week: cascade-archive every active
/// card and list, then archive the board container Space itself. v1 has
/// no server-side Space->Strand archive cascade (Strand lifecycle is
/// independent of its enclosing Space per `strand-and-message.md` §3), so
/// the client drives the cascade explicitly: each `ak.strand.archive`
/// and `ak.space.archive` is its own durable event. The board Space is
/// archived last so that, if any child archive is rejected, the board is
/// not left archived while cards remain active.
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_board_archive_cascade(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    board_space_id: String,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    let task_context = app.clone();
    let generation = app.session_generation.get_untracked();
    let account = app.active_account.get_untracked().map(|account| {
        (
            account.profile_id,
            account.authority,
            account.device_id,
            account.server_url,
        )
    });
    let fence = state_store.read(|store| store.realm_list_read_fence(&realm_id));
    let credential = token.get_untracked();
    board_status.revise(|value| *value = crate::i18n::tr("kanban.archive_board_pending"));
    spawn_write(task_context, async move {
        let discovery = (
            app.clone(),
            state_store.clone(),
            realm_id.clone(),
            board_space_id.clone(),
        );
        let result = with_authed_api(&base_url, credential, |api| async move {
            let (app, state_store, realm_id, board_space_id) = discovery;
            let http = api.sdk_http_client()?;
            let (spaces, strands) = futures_util::future::try_join(
                crate::transport::realm_read::list_realm_spaces_scoped(&http, &realm_id, &fence),
                crate::transport::realm_read::list_realm_strands_scoped(&http, &realm_id, &fence),
            )
            .await?;
            anyhow::ensure!(
                app.session_generation.get_untracked() == generation
                    && app.active_account.get_untracked().map(|account| (
                        account.profile_id,
                        account.authority,
                        account.device_id,
                        account.server_url
                    )) == account,
                "Account changed while discovering the board archive inventory"
            );
            state_store
                .read(|store| store.require_realm_list_read_fence(&realm_id, Some(&fence)))?;
            let spaces: Vec<crate::state::projection_views::SpaceContainerProjectionView> =
                spaces.into_iter().map(Into::into).collect();
            let strands: Vec<crate::state::projection_views::StrandProjectionView> =
                strands.into_iter().map(Into::into).collect();
            let (cards, lists) = full_board_archive_children(&board_space_id, &spaces, &strands)?;
            Ok((cards, lists))
        })
        .await;
        match result {
            Ok((cards, lists)) => dispatch_board_archive_selected(
                app,
                base_url,
                token,
                realm_id,
                actor_id,
                board_space_id,
                cards,
                lists,
                state_store,
                board_status,
            ),
            Err(error) => board_status
                .revise(|value| *value = format!("cannot archive board: {}", error.display())),
        }
    });
}

fn full_board_archive_children(
    board: &str,
    spaces: &[crate::state::projection_views::SpaceContainerProjectionView],
    strands: &[crate::state::projection_views::StrandProjectionView],
) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    let container = spaces
        .iter()
        .find(|space| space.space_id == board)
        .ok_or_else(|| anyhow::anyhow!("selected Board is absent from the complete inventory"))?;
    anyhow::ensure!(
        container.kind == "board" && container.state == arkret_wire::SpaceState::Active,
        "selected Board is not active"
    );
    let all_lists: std::collections::BTreeSet<String> = spaces
        .iter()
        .filter(|space| {
            space.kind == "list"
                && space.parent_space_id.as_deref() == Some(board)
                && space.realm_id == container.realm_id
        })
        .map(|space| space.space_id.clone())
        .collect();
    let lists: std::collections::BTreeSet<String> = spaces
        .iter()
        .filter(|space| {
            all_lists.contains(&space.space_id) && space.state == arkret_wire::SpaceState::Active
        })
        .map(|space| space.space_id.clone())
        .collect();
    let mut cards = std::collections::BTreeSet::new();
    for strand in strands.iter().filter(|strand| {
        strand.board_space_id.as_deref() == Some(board)
            && strand.state == arkret_wire::ObjectState::Active
    }) {
        anyhow::ensure!(
            strand.realm_id == container.realm_id
                && strand
                    .list_space_id
                    .as_ref()
                    .is_some_and(|id| all_lists.contains(id)),
            "active Board Card is outside the complete List inventory"
        );
        cards.insert(strand.strand_id.clone());
    }
    Ok((cards.into_iter().collect(), lists.into_iter().collect()))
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

#[allow(clippy::too_many_arguments)]
fn dispatch_board_archive_selected(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    board_space_id: String,
    active_cards: Vec<String>,
    active_list_ids: Vec<String>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) {
    if board_space_id.trim().is_empty() {
        board_status.revise(|value| {
            let next = "select a Board Space before archiving the board".to_owned();
            *value = next;
        });
        return;
    }

    // A visible/virtualized projection cannot prove complete bulk membership.
    // Discovery is complete before any optimistic operation or signature; each
    // ordinary lifecycle submission still needs its native current admission.

    // Build every archive event up front so a build error aborts before any
    // optimistic op is appended.
    let mut events: Vec<crate::operation::LocalOperation> = Vec::new();
    for strand_id in &active_cards {
        match crate::operation::ak_ops::strand_archive(&realm_id, &actor_id, strand_id)
            .and_then(|builder| builder.build_sdk_event("inkson"))
        {
            Ok(event) => events.push(event),
            Err(err) => {
                board_status.revise(|value| {
                    let next = format!("cannot archive board: {err}");
                    *value = next;
                });
                return;
            }
        }
    }
    for list_id in active_list_ids
        .iter()
        .chain(std::iter::once(&board_space_id))
    {
        match crate::operation::ak_ops::realm_archive(&realm_id, &actor_id, list_id)
            .and_then(|builder| builder.build_sdk_event("inkson"))
        {
            Ok(event) => events.push(event),
            Err(err) => {
                board_status.revise(|value| {
                    let next = format!("cannot archive board: {err}");
                    *value = next;
                });
                return;
            }
        }
    }

    // Retain each archive separately. An earlier accepted or durably queued
    // operation cannot be rolled back by a later submission failure.
    // Serialize every queued record up front so a typing failure aborts
    // before any optimistic op is appended.
    let mut records: Vec<serde_json::Value> = Vec::with_capacity(events.len());
    for event in &events {
        match queued_lifecycle_record(event, &actor_id) {
            Ok(record) => records.push(record),
            Err(err) => {
                board_status.revise(|value| {
                    let next = format!("cannot archive board: {err:#}");
                    *value = next;
                });
                return;
            }
        }
    }
    let operation_ids: Vec<String> = {
        state_store.write(|store| {
            events
                .iter()
                .zip(records)
                .map(|(event, record)| {
                    let operation_id = event.local_operation_id().to_string();
                    store.enqueue_local_projection_command(
                        operation_id.clone(),
                        Some(realm_id.clone()),
                        record,
                    );
                    operation_id
                })
                .collect()
        })
    };

    board_status.revise(|value| {
        let next = crate::i18n::tr("kanban.archive_board_pending");
        *value = next;
    });

    let base = base_url.clone();
    let api_token = token.get();
    {
        let task_context = app.clone();
        spawn_write(task_context, async move {
            let submission_store = state_store.clone();
            let outcome = with_authed_api(&base, api_token, |api| async move {
                let mut has_queued = false;
                for event in &events {
                    let operation_id = event.local_operation_id().to_string();
                    match api.event_submitter()?.submit_sdk_event(event).await {
                        Ok(response) => {
                            submission_store.write(|store| {
                                store.update_raw_operation_write_state(
                                    &operation_id,
                                    "accepted",
                                    Some(response.event_id),
                                    None,
                                )
                            });
                        }
                        Err(error) if crate::event_submit::is_durably_queued_error(&error) => {
                            has_queued = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(has_queued)
            })
            .await;
            match outcome {
                Ok(true) => board_status.revise(|value| {
                    let next = WriteState::Queued.localized_explanation();
                    *value = next;
                }),
                Ok(false) => board_status.revise(|value| {
                    let next = crate::i18n::tr("kanban.archive_board_done");
                    *value = next;
                }),
                Err(error) => {
                    state_store.write(|store| {
                        drop_unsubmitted_archive_operations(store, &operation_ids, &error.display())
                    });
                    board_status.revise(|value| {
                        let next = format!(
                            "{} {}",
                            crate::i18n::tr("kanban.archive_board_action"),
                            error.display()
                        );
                        *value = next;
                    });
                }
            }
        });
    };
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
