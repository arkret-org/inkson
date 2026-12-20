use super::*;

pub(in super::super) fn submit_kanban_operation_event(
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
pub(in super::super) fn submit_column_rename(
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

/// Build and submit a card-create event.
pub(in super::super) fn submit_kanban_card_create(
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
