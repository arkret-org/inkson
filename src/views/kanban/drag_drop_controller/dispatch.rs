use super::*;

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
pub(in super::super) fn dispatch_strand_position_move(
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
pub(in super::super) fn space_container_state_from_projection(
    state: &arkret_sdk::SpaceState,
) -> SpaceContainerLifecycleState {
    match state {
        arkret_sdk::SpaceState::Archived => SpaceContainerLifecycleState::Archived,
        arkret_sdk::SpaceState::Tombstoned => SpaceContainerLifecycleState::Tombstoned,
        arkret_sdk::SpaceState::Active => SpaceContainerLifecycleState::Active,
    }
}

/// Map the authoritative SDK projection lifecycle into the UI lifecycle.
pub(in super::super) fn strand_lifecycle_from_projection(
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
pub(in super::super) fn dispatch_space_container_lifecycle(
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
pub(in super::super) fn dispatch_strand_lifecycle(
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
pub(in super::super) fn dispatch_board_archive_cascade(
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

pub(super) fn full_board_archive_children(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_board_archive_selected(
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
