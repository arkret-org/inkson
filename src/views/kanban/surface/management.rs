use super::*;

pub(in super::super) fn board_management(
    scope: &Scope,
    board: Board,
    complete: glory::Bond<bool>,
) -> View {
    let c = board.controller;
    let pending_boards = pending_boards(scope, &board);
    let ready = board.ready;
    let shared_order = scope.cage(false);
    let permission_board = board.clone();
    let permissions = crate::presentation::widgets::resource(scope, move || {
        permission_board.app.session_generation.get();
        permission_board.app.state_revision.get();
        let account = permission_board.app.active_account.get();
        let store = permission_board.app.state_store.clone();
        let realm = permission_board.local_realm.clone();
        let options = c.board_space_options.get();
        async move {
            let account =
                account.ok_or_else(|| "Sign in before changing Realm defaults".to_owned())?;
            let actor = arkret_sdk::ActorId::account(account.authority);
            let realm = arkret_sdk::RealmId::new(realm).map_err(|error| error.to_string())?;
            Ok(store.read(|store| {
                options
                    .into_iter()
                    .filter_map(|option| {
                        let target = arkret_sdk::WireResourceSelector::space(
                            realm.clone(),
                            option.id.clone(),
                        );
                        store
                            .local_authorization_preview(
                                &actor,
                                arkret_wire::CapabilityActionId::SPACE_UPDATE,
                                &target,
                            )
                            .map(|_| option.id)
                    })
                    .collect::<std::collections::BTreeSet<_>>()
            }))
        }
    });
    let order_app = board.app.clone();
    let order_realm = board.local_realm.clone();
    let source = scope.bond(move || {
        order_app.state_revision.get();
        let mut options = c.board_space_options.get();
        let order = order_app.state_store.read(|store| {
            crate::account_data::effective_navigation_order(
                store,
                &order_realm,
                crate::account_data::NavigationKind::Boards,
            )
        });
        let shared = shared_order.get();
        if !shared {
            options.sort_by_key(|option| {
                order
                    .iter()
                    .position(|id| id == option.id.as_str())
                    .unwrap_or(usize::MAX)
            });
        }
        (options, pending_boards.get(), shared)
    });
    let requested = scope.cage(None::<(arkret_sdk::SpaceId, bool)>);
    scope.effect(move || {
        let Some((id, archive)) = requested.get() else {
            return;
        };
        if c.selected_board.get().as_ref() != Some(&id)
            || !complete.get()
            || (archive && !ready.get())
        {
            return;
        }
        requested.revise(|value| *value = None);
        if archive {
            c.archive_board_confirm_open.revise(|value| *value = true);
        } else {
            c.board_popover
                .revise(|value| *value = BoardToolbarPopover::ArchivedItems);
        }
    });
    let options = scope.bond(move || source.get().0);
    let drag = drag_surface::BoardDrag::new(scope, board.clone());
    let mode = drag.clone();
    scope.effect(move || mode.shared_order.set(shared_order.get()));
    let display = board.clone();
    // Keep each row, event handler and target registration attached to the
    // canonical Board id while its position/rank changes after a receipt.
    let board_rows = Box::new(
        glory::ui::each(options)
            .key(|option| option.id.clone())
            .children(move |row| {
                let board = display.clone();
                let drag = drag.clone();
                glory::ui::widget(move |scope| {
                    let option = row.value.get_untracked();
                    let pre_join_titles = board.pre_join_titles;
                    let label = scope.bond(move || {
                        let option = row.value.get();
                        kanban_title_label(
                            &option.title,
                            option.id.as_str(),
                            &pre_join_titles.get(),
                        )
                    });
                    let id = option.id.clone();
                    let row_id = id.clone();
                    let node = scope.cage(None);
                    drag.board_row(scope, node, id.clone());
                    let motion = drag.board_motion;
                    let layout = drag.clone();
                    let layout_id = row_id.clone();
                    let mut controls: Vec<View> = Vec::new();
                    {
                        let drag = drag.clone();
                        let permission_id = option.id.clone();
                        let rank_owner = board.clone();
                        let can_move = scope.bond(move || {
                            rank_owner.app.state_revision.get();
                            row.value.get().state == SpaceContainerLifecycleState::Active
                                && options.get().len() > 1
                                && (!shared_order.get()
                                    || (rank_owner.structural_rank_ready()
                                        && permissions
                                            .data
                                            .get()
                                            .and_then(Result::ok)
                                            .is_some_and(|allowed| {
                                                allowed.contains(&permission_id)
                                            })))
                        });
                        controls.push(Box::new(
                            glory::prelude::view()
                                .class(scope.bond(move || {
                                    if can_move.get() {
                                        "board-order-grip"
                                    } else {
                                        "board-order-grip is-disabled"
                                    }
                                    .to_owned()
                                }))
                                .name(scope.bond(move || {
                                    format!(
                                        "{} {}",
                                        crate::i18n::tr("kanban.ui.move_board"),
                                        label.get()
                                    )
                                }))
                                .semantics(Some(Box::new(glory::render::Semantics {
                                    drag_capture: Some(glory::render::DragCapture::Threshold),
                                    ..Default::default()
                                })))
                                .fill(crate::components::ui_icon("grip-vertical"))
                                .on(glory::render::EventKind::Drag, move |event| {
                                    // A readiness/permission refresh must still release
                                    // an active pointer gesture. Submission rechecks its
                                    // current write gate and signed admission authority.
                                    if can_move.get_untracked()
                                        || matches!(
                                            event,
                                            glory::render::Event::Drag {
                                                phase: glory::render::DragPhase::Drop
                                                    | glory::render::DragPhase::Cancel,
                                                ..
                                            }
                                        )
                                    {
                                        drag.event(
                                            event,
                                            drag_surface::DragSubject::Board(id.clone()),
                                        );
                                    }
                                }),
                        ));
                    }
                    controls.push(Box::new(
                        glory::ui::text()
                            .class("board-management-name")
                            .content(label),
                    ) as View);
                    let browse_id = option.id.clone();
                    let archive_id = option.id.clone();
                    controls.push(stack(
                        "board-management-actions",
                        vec![Box::new(
                            sapid::dropdown_menu(format!("board-actions-{}", scope.id().slot()))
                                .unstyled()
                                .class("board-action-menu")
                                .label(board.app.translated(scope, "kanban.board_actions"))
                                .width(208.0)
                                .trigger_content(crate::components::ui_icon("more-horizontal"))
                                .position(
                                    sapid::AnchorPlacement::new(
                                        sapid::AnchorSide::Bottom,
                                        sapid::AnchorAlign::End,
                                    )
                                    .gap(4.0),
                                )
                                .item(
                                    sapid::menu_item("browse")
                                        .class("board-menu-item")
                                        .label(board.app.translated(scope, "kanban.archive.open"))
                                        .on_activate(move || {
                                            c.selected_board
                                                .revise(|value| *value = Some(browse_id.clone()));
                                            requested.revise(|value| {
                                                *value = Some((browse_id.clone(), false))
                                            });
                                        }),
                                )
                                .item(
                                    sapid::menu_item("archive")
                                        .class("board-menu-item archive-board-button")
                                        .label(
                                            board
                                                .app
                                                .translated(scope, "kanban.archive_board_action"),
                                        )
                                        .enabled(ready)
                                        .on_activate(move || {
                                            c.selected_board
                                                .revise(|value| *value = Some(archive_id.clone()));
                                            requested.revise(|value| {
                                                *value = Some((archive_id.clone(), true))
                                            });
                                        }),
                                ),
                        )],
                    ));
                    glory::ui::view()
                        .node_ref(node)
                        .style(scope.bond(move || layout.board_row_style(&layout_id)))
                        .class(scope.bond(move || {
                            if motion.get().is_some_and(|(source, _)| source == row_id) {
                                "board-order-row dragging".to_owned()
                            } else {
                                "board-order-row".to_owned()
                            }
                        }))
                        .fill(controls)
                        .build(scope)
                })
            }),
    ) as View;
    let display = board.clone();
    let pending_rows = reactive_distinct(
        scope.bond(move || (options.get().is_empty(), source.get().1)),
        move |scope, (no_boards, pending)| {
            let board = display.clone();
            let mut rows: Vec<View> = Vec::new();
            for pending in pending {
                let retry = board.clone();
                let ready = board.create_ready;
                let retryable = pending.is_retryable();
                let operation_id = pending.operation_id.clone();
                let mut label = format!("{} ({})", pending.title, pending.status_hint());
                if retryable {
                    label.push_str(&format!(" · {}", crate::i18n::tr("kanban.create.retry")));
                }
                rows.push(Box::new(
                    sapid::button()
                        .unstyled()
                        .class("secondary board-create-pending")
                        .enabled(scope.bond(move || retryable && ready.get()))
                        .name(label.clone())
                        .fill(vec![crate::components::ui_icon("board"), plain(label)])
                        .on_press(move || retry.retry_board(operation_id.clone())),
                ));
            }
            if rows.is_empty() && no_boards {
                rows.push(paragraph(
                    "muted",
                    board.app.translated(scope, "kanban.ui.no_boards"),
                ));
            }
            stack("board-management-pending", rows)
        },
    );
    let rows = stack("board-management-panel", vec![board_rows, pending_rows]);
    let create = board.clone();
    let reset_order = board.clone();
    let toolbar = line(
        "board-management-toolbar",
        vec![
            Box::new(
                sapid::button()
                    .unstyled()
                    .class(scope.bond(move || {
                        if shared_order.get() {
                            "secondary navigation-order-personal"
                        } else {
                            "primary navigation-order-personal"
                        }
                        .to_owned()
                    }))
                    .label(
                        board
                            .app
                            .translated(scope, "realm.navigation_order_personal"),
                    )
                    .on_press(move || shared_order.revise(|value| *value = false)),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class(scope.bond(move || {
                        if shared_order.get() {
                            "primary navigation-order-default"
                        } else {
                            "secondary navigation-order-default"
                        }
                        .to_owned()
                    }))
                    .label(
                        board
                            .app
                            .translated(scope, "realm.navigation_order_default"),
                    )
                    .on_press(move || shared_order.revise(|value| *value = true)),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("secondary navigation-order-reset")
                    .label(board.app.translated(scope, "realm.navigation_order_reset"))
                    .on_press(move || {
                        crate::presentation::realm_navigation::reset_navigation(
                            reset_order.app.clone(),
                            &reset_order.local_realm,
                            crate::account_data::NavigationKind::Boards,
                        )
                    }),
            ),
            action(
                scope,
                board.app.clone(),
                "board-management-create",
                "kanban.ui.new_board",
                "secondary",
                ready,
                move || {
                    c.board_popover
                        .revise(|value| *value = BoardToolbarPopover::CreateBoard)
                },
            ),
        ],
    );
    let create_panel = create_dialog(
        board.app.clone(),
        c.board_popover,
        c.new_board_title,
        board.create_ready,
        move || create.create_board(),
    );
    let archive_panel = archive_drawer(scope, board.clone());
    let confirmations = dialogs(scope, board);
    stack(
        "realm-board-management",
        vec![toolbar, rows, create_panel, archive_panel, confirmations],
    )
}

pub(super) fn board_allowed(scope: &Scope, board: Board) -> View {
    let app = board.app.clone();
    let c = board.controller;
    let add_list = {
        let board = board.clone();
        let active = scope.bond(move || c.selected_board.get().is_some());
        reactive_distinct(active, move |scope, selected| {
            if selected {
                let board = board.clone();
                let write_ready = board.ready;
                let add_list_ready =
                    scope.bond(move || write_ready.get() && c.selected_board.get().is_some());
                let label = board.app.translated(scope, "kanban.add_list").into();
                let content = line(
                    "actions board-list-compose board-add-list",
                    vec![
                        Box::new(
                            sapid::text_field()
                                .placeholder(
                                    board.app.translated(scope, "kanban.ui.new_list_title"),
                                )
                                .unstyled()
                                .class("input new-column-input")
                                .name(board.app.translated(scope, "kanban.ui.new_list_title"))
                                .value(c.new_column_title)
                                // A current refresh gates submission without
                                // discarding input into this local draft.
                                .enabled(true)
                                .on_value_change(move |next| {
                                    c.new_column_title.revise(|value| *value = next)
                                }),
                        ),
                        action(
                            scope,
                            board.app.clone(),
                            "add-column-button",
                            "kanban.add_list",
                            "secondary btn",
                            add_list_ready,
                            move || board.add_column(),
                        ),
                    ],
                );
                add_list_popover(scope, c.board_popover, label, content)
            } else {
                empty()
            }
        })
    };
    let create = board.clone();
    let create_panel = create_dialog(
        app.clone(),
        c.board_popover,
        c.new_board_title,
        board.create_ready,
        move || create.create_board(),
    );
    let feedback = scope.bond({
        let app = app.clone();
        move || {
            let notice = c.board_status.0.get();
            if let BoardNotice::Message(message) = notice {
                return BoardFeedback::Message(message);
            }
            app.state_revision.get();
            app.state_store.read(|store| {
                store.with_unoverlaid_account_fields(|state| {
                    operation_feedback(&notice, &state.raw_operations)
                })
            })
        }
    });
    let indicator = scope.bond({
        let app = app.clone();
        move || {
            app.locale.get();
            match feedback.get() {
                BoardFeedback::Message(message) => ("activity", message),
                BoardFeedback::Pending => ("refresh", app.tr("kanban.sync.pending")),
                BoardFeedback::Complete => ("check", app.tr("kanban.sync.complete")),
                BoardFeedback::Failed(reason) => (
                    "alert",
                    reason.map_or_else(
                        || app.tr("kanban.sync.failed"),
                        |detail| format!("{} · {detail}", app.tr("kanban.sync.failed")),
                    ),
                ),
            }
        }
    });
    let visible = scope.bond(move || !indicator.get().1.is_empty());
    let status = reactive_distinct(visible, move |scope, visible| {
        if !visible {
            return empty();
        }
        let label = scope.bond(move || indicator.get().1);
        let symbol = scope.bond(move || indicator.get().0);
        let mut icon = Some(reactive_distinct(symbol, |_, icon| {
            crate::components::icons::ui_icon_with_class(
                icon,
                &format!("ui-icon board-status-{icon}"),
            )
        }));
        Box::new(
            glory::ui::view().class("board-sync-status").fill(
                sapid::popover(format!("board-write-status-{}", scope.id().slot()))
                    .unstyled()
                    .class("board-toolbar-popover board-sync-details")
                    .label(label)
                    .show_close(false)
                    .trigger_content(move || icon.take().unwrap_or_else(empty))
                    .content(move || plain(label)),
            ),
        ) as View
    });
    let mut status = Some(status);
    let status = Box::new(
        sapid::portal(&app.workspace_navigation.header_portals, "board-status")
            .content(move || status.take().unwrap_or_else(empty)),
    );
    let grid = board_grid(scope, board.clone(), add_list);
    let maintenance = maintenance(scope, board.clone(), false);
    let archive_panel = archive_drawer(scope, board.clone());
    let dialogs = dialogs(scope, board.clone());
    let detail = card_detail(
        scope,
        board.app.clone(),
        c,
        CardDetailContext {
            principal_id: board.principal.clone(),
            authority: board.authority.clone(),
            device_id: board.device.clone(),
            selected_realm_id: board.realm.clone(),
            projection_realm_id: board.projection_realm.clone(),
            synthesis_entries: board.synthesis,
            pre_join_titles: board.pre_join_titles,
            selected_scope_security_encrypted: board.security,
        },
    );
    stack(
        "timeline kanban-panel",
        vec![
            create_panel,
            status,
            grid,
            maintenance,
            archive_panel,
            dialogs,
            detail,
        ],
    )
}

pub(in super::super) fn board_surface(scope: &Scope, board: Board) -> View {
    let app = board.app.clone();
    let realm = board.realm.clone();
    let allowed = {
        let app = app.clone();
        let realm = realm.clone();
        scope.bond(move || {
            app.state_store
                .read(|store| store.realm_allows_spaces(&realm))
        })
    };
    crate::presentation::widgets::reactive_distinct(allowed, move |scope, allowed| {
        if allowed {
            board_allowed(scope, board.clone())
        } else {
            let app = app.clone();
            let realm = realm.clone();
            stack(
                "timeline kanban-panel direct-conversation-board-unavailable",
                vec![
                    paragraph(
                        "",
                        app.translated(scope, "kanban.direct_conversation_unavailable"),
                    ),
                    action(
                        scope,
                        app.clone(),
                        "kanban-open-conversation",
                        "kanban.ui.discussion",
                        "secondary",
                        true,
                        move || {
                            app.navigate(Route::Chat {
                                realm_id: realm.clone(),
                                message: String::new(),
                            })
                        },
                    ),
                ],
            )
        }
    })
}
