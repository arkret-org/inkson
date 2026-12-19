use glory::prelude::Widget;

use super::*;
use crate::presentation::widgets::reactive_distinct;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod lifetime_tests;
fn disclosure(
    scope: &Scope,
    key: &str,
    label: String,
    open: Cage<bool>,
    children: Rc<dyn Fn(&Scope) -> View>,
) -> View {
    let owner = scope.id().slot();
    Box::new(
        sapid::collapsible(format!("{key}-{owner}"))
            .unstyled()
            .class(format!("event board-maintenance {key}"))
            .label(label)
            .open(open)
            .on_open_change(move |next| open.revise(|value| *value = next))
            .content(move || {
                let children = children.clone();
                glory::ui::widget(move |scope| children(scope).show_in(scope))
            }),
    )
}

pub(super) fn create_dialog(
    app: Rc<InksonContext>,
    state: Cage<BoardToolbarPopover>,
    title: Cage<String>,
    ready: impl Into<glory::Vary<bool>>,
    create: impl Fn() + Clone + 'static,
) -> View {
    let ready = ready.into();
    reactive_distinct(state, move |scope, open| {
        if open != BoardToolbarPopover::CreateBoard {
            return empty();
        }
        confirmation(
            scope,
            app.clone(),
            "board-create-dialog",
            app.translated(scope, "kanban.ui.new_board"),
            stack(
                "modal-body workflow-form",
                vec![
                    input(
                        scope,
                        app.clone(),
                        "new-board-title-input",
                        "kanban.ui.board_title",
                        title,
                        true,
                    ),
                    line(
                        "modal-foot",
                        vec![action(
                            scope,
                            app.clone(),
                            "create-board-space-button",
                            "kanban.ui.create_board",
                            "primary",
                            ready.clone(),
                            create.clone(),
                        )],
                    ),
                ],
            ),
            move || state.revise(|v| *v = BoardToolbarPopover::None),
        )
    })
}

fn add_list_popover(
    scope: &Scope,
    state: Cage<BoardToolbarPopover>,
    label: glory::Vary<String>,
    body: View,
) -> View {
    let mut body = Some(body);
    Box::new(
        glory::ui::view().class("board-toolbar-add-list").fill(
            sapid::popover(format!("board-add-list-{}", scope.id().slot()))
                .unstyled()
                .class("board-toolbar-popover board-add-list-panel")
                .label(label)
                .open(scope.bond(move || state.get() == BoardToolbarPopover::AddList))
                .on_open_change(move |open| {
                    state.revise(|current| {
                        if open {
                            *current = BoardToolbarPopover::AddList;
                        } else if *current == BoardToolbarPopover::AddList {
                            *current = BoardToolbarPopover::None;
                        }
                    })
                })
                .show_close(false)
                .width(sapid::PopoverWidth::Px(288.0))
                .placement(
                    glory::render::AnchorPlacement::new(
                        glory::render::AnchorSide::Bottom,
                        glory::render::AnchorAlign::Start,
                    )
                    .gap(4.0),
                )
                .content_policy(sapid::ContentPolicy::KeepMounted)
                .content(move || body.take().unwrap_or_else(empty)),
        ),
    )
}

fn pending_boards(scope: &Scope, board: &Board) -> glory::Bond<Vec<PendingBoardCreate>> {
    scope.bond({
        let board = board.clone();
        move || {
            board.app.state_revision.get();
            board.app.state_store.read(|store| {
                store.with_unoverlaid_account_fields(|state| {
                    pending_board_creates_from_ops(&state.raw_operations, &board.local_realm)
                })
            })
        }
    })
}

pub(super) fn board_management(scope: &Scope, board: Board, complete: glory::Bond<bool>) -> View {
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
                            .local_authorization_preview(&actor, "ak.space.update", &target)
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
                let ready = board.ready;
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
        ready,
        move || create.create_board(),
    );
    let archive_panel = archive_drawer(scope, board.clone());
    let confirmations = dialogs(scope, board);
    stack(
        "realm-board-management",
        vec![toolbar, rows, create_panel, archive_panel, confirmations],
    )
}

fn board_allowed(scope: &Scope, board: Board) -> View {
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
        board.ready,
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
                BoardFeedback::Placing => ("refresh", app.tr("kanban.sync.placing")),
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
pub(super) fn board_surface(scope: &Scope, board: Board) -> View {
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

fn board_grid(scope: &Scope, board: Board, add_list: View) -> View {
    let grid_node = scope.cage(None);
    let columns = board.columns;
    let current = board.page;
    let selected = board.controller.selected_card;
    let page_state = scope
        .bond(move || card_current_page(&columns.get(), current.get(), selected.get().as_ref()));
    let pages = {
        let board = board.clone();
        reactive(page_state, move |scope, (_, count)| {
            if count <= 1 {
                return empty();
            }
            let page = board.page;
            line(
                "actions kanban-card-pages",
                vec![
                    action(
                        scope,
                        board.app.clone(),
                        "kanban-previous-page",
                        "kanban.ui.previous_cards",
                        "secondary",
                        scope.bond(move || page.get() > 0),
                        move || page.revise(|value| *value = value.saturating_sub(1)),
                    ),
                    paragraph(
                        "",
                        scope.bond(move || {
                            crate::i18n::tr_args(
                                "kanban.ui.card_page",
                                &[
                                    ("page", (page.get().min(count - 1) + 1).to_string()),
                                    ("total", count.to_string()),
                                ],
                            )
                        }),
                    ),
                    action(
                        scope,
                        board.app.clone(),
                        "kanban-next-page",
                        "kanban.ui.next_cards",
                        "secondary",
                        scope.bond(move || page.get() < count - 1),
                        move || page.revise(|value| *value += 1),
                    ),
                ],
            )
        })
    };
    let active = scope.bond(move || {
        columns
            .get()
            .into_iter()
            .filter(|column| column.state == SpaceContainerLifecycleState::Active)
            .collect::<Vec<_>>()
    });
    let ids = scope.bond(move || {
        page_state
            .get()
            .0
            .into_iter()
            .map(|id| id.to_string())
            .collect::<BTreeSet<_>>()
    });
    let local_keys = scope.bond({
        let app = board.app.clone();
        let realm = board.local_realm.clone();
        move || {
            let _ = app.state_revision.get();
            app.state_store.read(|store| {
                store.with_unoverlaid_account_fields(|state| {
                    state
                        .raw_operations
                        .iter()
                        .filter(|row| {
                            row.realm_id.as_deref() == Some(realm.as_str())
                                && row.payload.get("effect").is_some()
                        })
                        .filter_map(|row| {
                            Some((
                                raw_operation_create_target_id(&row.payload)?,
                                row.operation_id.clone(),
                            ))
                        })
                        .collect::<BTreeMap<_, _>>()
                })
            })
        }
    });
    let phase = scope.bond({
        let board = board.clone();
        move || {
            if board.controller.selected_board.get().is_some() && !active.get().is_empty() {
                return None;
            }
            let _ = board.app.state_revision.get();
            let selected = board.controller.selected_board.get().is_some();
            let pending = if selected {
                None
            } else {
                board.app.state_store.read(|store| {
                    store
                        .with_unoverlaid_account_fields(|state| {
                            pending_board_creates_from_ops(
                                &state.raw_operations,
                                &board.local_realm,
                            )
                        })
                        .pop()
                })
            };
            Some((selected, pending))
        }
    });
    let controller = board.controller;
    let lists = reactive_distinct(phase, move |scope, empty_state| {
        if let Some((selected, pending)) = empty_state {
            if let Some(pending) = pending {
                let message = match pending.state {
                    PendingBoardStatus::Creating => "kanban.create.preparing_hint",
                    PendingBoardStatus::AwaitingConfirmation => "kanban.create.waiting_hint",
                    PendingBoardStatus::Interrupted => "kanban.create.interrupted_hint",
                    PendingBoardStatus::Unconfirmed => "kanban.create.unconfirmed_hint",
                    PendingBoardStatus::Failed { .. } => "kanban.create.failed",
                };
                let mut content = vec![
                    heading(3, "pending-board-title", pending.title.clone()),
                    paragraph(
                        "muted",
                        pending
                            .error
                            .clone()
                            .unwrap_or_else(|| board.app.tr(message)),
                    ),
                ];
                if pending.is_retryable() {
                    let board = board.clone();
                    content.push(action(
                        scope,
                        board.app.clone(),
                        "retry-board-create",
                        "kanban.create.retry",
                        "secondary",
                        board.ready,
                        move || board.retry_board(pending.operation_id.clone()),
                    ));
                }
                return stack("board-empty-state", content);
            }
            if selected {
                return stack(
                    "board-first-list",
                    vec![
                        crate::components::empty_state::symbol("board"),
                        heading(2, "", board.app.translated(scope, "kanban.ui.no_lists_yet")),
                        paragraph(
                            "muted",
                            board.app.translated(scope, "kanban.ui.first_list_hint"),
                        ),
                    ],
                );
            }
            return stack(
                "board-empty-state",
                vec![crate::components::empty_state(
                    scope,
                    board.app.clone(),
                    crate::components::EmptyStateProps {
                        title: board.app.tr("kanban.ui.no_board_selected"),
                        kind: crate::components::EmptyStateKind::Empty,
                        message: Some(board.app.tr("kanban.ui.choose_board_hint")),
                        test_id: Some("kanban-empty-board".into()),
                    },
                )],
            );
        }
        let drag = drag_surface::BoardDrag::new(scope, board.clone());
        drag.lists.grid.set(Some(grid_node));
        let board = board.clone();
        Box::new(
            glory::ui::each(active)
                .key(|column| column.id.clone())
                .children(move |row| {
                    let board = board.clone();
                    let drag = drag.clone();
                    glory::ui::widget(move |scope| {
                        column_view(
                            scope,
                            board.clone(),
                            row.value,
                            ids,
                            local_keys,
                            drag.clone(),
                        )
                        .build(scope)
                    })
                }),
        ) as View
    });
    let grid = Box::new(
        glory::ui::view()
            .node_ref(grid_node)
            .class(scope.bond(move || {
                format!(
                    "board-grid kanban-board-grid{}{}",
                    if controller.dragging_card.get().is_some() {
                        " is-dragging"
                    } else {
                        ""
                    },
                    if controller.dragging_column.get().is_some() {
                        " is-column-dragging"
                    } else {
                        ""
                    },
                )
            }))
            .fill(vec![lists, add_list]),
    ) as View;
    stack("kanban-board-container", vec![pages, grid])
}
fn column_view(
    scope: &Scope,
    board: Board,
    column: Cage<KanbanColumn>,
    ids: glory::Bond<BTreeSet<String>>,
    local_keys: glory::Bond<BTreeMap<String, String>>,
    drag: Rc<drag_surface::BoardDrag>,
) -> View {
    let c = board.controller;
    let column_id = column.get_untracked().id;
    let node = scope.cage(None);
    let title = scope.bond(move || {
        let column = column.get();
        // A current List name can arrive independently of its pre-join original.
        kanban_title_label(&column.title, &column.id, &BTreeSet::new())
    });
    let title_view = {
        let board = board.clone();
        let column_id = column_id.clone();
        reactive_distinct(c.editing_column_id, move |scope, editing| {
            if editing.as_deref() == Some(column_id.as_str()) {
                let rename = board.clone();
                Box::new(
                    sapid::text_field()
                        .unstyled()
                        .class("entity-title column-rename-input")
                        .value(c.editing_column_title)
                        .on_value_change(move |next| {
                            c.editing_column_title.revise(|value| *value = next)
                        })
                        .on_commit(move |_| rename.rename_column(&column.get_untracked())),
                )
            } else {
                Box::new(
                    sapid::button()
                        .unstyled()
                        .class("entity-title kanban-column-title")
                        .name(scope.bond({
                            let column_id = column_id.clone();
                            move || format!("{} ({column_id})", title.get())
                        }))
                        .label(title)
                        .enabled(board.ready)
                        .on_press(move || {
                            let current = column.get_untracked();
                            c.editing_column_title
                                .revise(|value| *value = current.title);
                            c.editing_column_id
                                .revise(|value| *value = Some(current.id));
                        }),
                )
            }
        })
    };
    let count = scope.bond(move || {
        column
            .get()
            .cards
            .iter()
            .filter(|card| card.lifecycle == StrandLifecycleState::Active)
            .count()
            .to_string()
    });
    let list_menu = {
        let archive = board.clone();
        Box::new(
            sapid::dropdown_menu(format!("list-actions-{}", scope.id().slot()))
                .unstyled()
                .class("board-action-menu list-actions-menu")
                .label(board.app.translated(scope, "kanban.list_actions"))
                .width(176.0)
                .trigger_content(crate::components::ui_icon("more-horizontal"))
                .position(
                    sapid::AnchorPlacement::new(sapid::AnchorSide::Bottom, sapid::AnchorAlign::End)
                        .gap(4.0),
                )
                .item(
                    sapid::menu_item("archive")
                        .class("board-menu-item list-archive-button")
                        .label(board.app.translated(scope, "kanban.archive_action"))
                        .enabled(board.ready)
                        .on_activate(move || {
                            let current = column.get_untracked();
                            let count = current
                                .cards
                                .iter()
                                .filter(|card| card.lifecycle == StrandLifecycleState::Active)
                                .count();
                            archive
                                .controller
                                .list_archive_confirm
                                .revise(|value| *value = Some((current.id, current.title, count)));
                        }),
                ),
        ) as View
    };
    let header = {
        let drag = drag.clone();
        let column_id = column_id.clone();
        Box::new(
            glory::ui::view()
                .class("event-head board-column-head")
                .name(scope.bond(move || format!("Move list {}", title.get())))
                .semantics(Some(Box::new(glory::render::Semantics {
                    drag_capture: Some(glory::render::DragCapture::Press),
                    ..Default::default()
                })))
                .on(glory::render::EventKind::Drag, move |event| {
                    drag.event(
                        event,
                        drag_surface::DragSubject::Column(DraggedColumn {
                            column_id: column_id.clone(),
                        }),
                    )
                })
                .fill(vec![
                    line("board-column-title", vec![title_view]),
                    line(
                        "board-column-header-actions",
                        vec![paragraph("badge", count), list_menu],
                    ),
                ]),
        ) as View
    };
    drag.column(scope, node, &column.get_untracked());
    let cards = {
        let board = board.clone();
        let drag = drag.clone();
        let column_id = column_id.clone();
        let active = scope.bond(move || {
            let ids = ids.get();
            let keys = local_keys.get();
            column
                .get()
                .cards
                .into_iter()
                .filter(|card| {
                    card.lifecycle == StrandLifecycleState::Redacted
                        || (card.lifecycle == StrandLifecycleState::Active
                            && (ids.contains(&card.id)
                                || (!card.state.is_settled()
                                    && keys.contains_key(&card.id)
                                    && arkret_sdk::StrandId::new(card.id.clone()).is_err())))
                })
                .map(|card| {
                    (
                        keys.get(&card.id)
                            .cloned()
                            .unwrap_or_else(|| card.id.clone()),
                        card,
                    )
                })
                .collect::<Vec<_>>()
        });
        Box::new(
            glory::ui::each(active)
                .key(|(key, _)| key.clone())
                .children(move |row| {
                    let board = board.clone();
                    let drag = drag.clone();
                    let column_id = column_id.clone();
                    glory::ui::widget(move |scope| {
                        let card = scope.bond(move || row.value.get().1);
                        card_tile(scope, board.clone(), column_id.clone(), card, drag.clone())
                            .build(scope)
                    })
                }),
        ) as View
    };
    let tail = drag.placeholder(scope, column_id.clone(), None);
    let composer = {
        let board = board.clone();
        reactive(c.adding_card_to, move |scope, adding| {
            if adding.as_deref() != Some(column.get_untracked().id.as_str()) {
                let column_id = column.get_untracked().id.clone();
                return action(
                    scope,
                    board.app.clone(),
                    "add-card-button",
                    "kanban.add_card",
                    "secondary board-add-card",
                    scope.bond({
                        let ready = board.ready;
                        let accepted =
                            arkret_sdk::SpaceId::new(column.get_untracked().id.as_str()).is_ok();
                        move || ready.get() && accepted
                    }),
                    move || {
                        c.adding_card_to
                            .revise(|value| *value = Some(column_id.clone()))
                    },
                );
            }
            let save = board.clone();
            stack(
                "board-card-composer",
                vec![
                    stack(
                        "board-card-composer-card",
                        vec![Box::new(
                            sapid::text_field()
                                .placeholder(board.app.translated(scope, "kanban.ui.card_title"))
                                .unstyled()
                                .class("board-card-composer-input new-card-title-input")
                                .name(crate::i18n::tr("kanban.ui.card_title"))
                                .value(c.new_card_title)
                                .multiline(true)
                                .on_value_change(move |next| {
                                    if next.chars().count() <= 512 {
                                        c.new_card_title.revise(|value| *value = next);
                                    }
                                }),
                        )],
                    ),
                    line(
                        "board-card-composer-actions",
                        vec![
                            action(
                                scope,
                                board.app.clone(),
                                "save-card-button",
                                "kanban.ui.save_card",
                                "primary board-card-composer-save",
                                board.ready,
                                move || save.create_card(column.get_untracked()),
                            ),
                            action(
                                scope,
                                board.app.clone(),
                                "cancel-card-composer",
                                "common.cancel",
                                "secondary",
                                true,
                                move || {
                                    c.adding_card_to.revise(|value| *value = None);
                                    c.new_card_title.revise(|value| value.clear());
                                },
                            ),
                        ],
                    ),
                ],
            )
        })
    };
    let drag_column_id = column_id.clone();
    let placeholder = drag.lists.placeholder(scope, column_id.clone());
    let preview = drag.lists.preview;
    let style = drag.lists.column_style(scope, column_id.clone());
    let tile = Box::new(
        glory::prelude::view()
            .class(scope.bond(move || {
                format!(
                    "event board-column kanban-column{}{}{}",
                    if preview.get().is_some_and(|(id, _)| id == column_id) {
                        " list-drag-source"
                    } else {
                        ""
                    },
                    if c.dragging_card.get().is_some() {
                        " drop-zone-available"
                    } else {
                        ""
                    },
                    if c.drop_target_column.get().as_deref() == Some(column_id.as_str()) {
                        " is-drop-target"
                    } else {
                        ""
                    }
                )
            }))
            .style(style)
            .node_ref(node)
            .on(glory::render::EventKind::Drag, move |event| {
                // Only the header starts a List drag. The body still receives Card drops.
                if matches!(
                    event,
                    glory::render::Event::Drag {
                        phase: glory::render::DragPhase::Start,
                        ..
                    }
                ) {
                    return;
                }
                drag.event(
                    event,
                    drag_surface::DragSubject::Column(DraggedColumn {
                        column_id: drag_column_id.clone(),
                    }),
                );
            })
            .fill(vec![header, cards, tail, composer]),
    ) as View;
    Box::new(glory::ui::fragment(vec![placeholder, tile]))
}
fn card_tile(
    scope: &Scope,
    board: Board,
    column: String,
    card: glory::Bond<KanbanCard>,
    drag: Rc<drag_surface::BoardDrag>,
) -> View {
    let node = scope.cage(None);
    // Rebind identity without remounting the tile when the signed create
    // replaces the local handle. Rank and content changes keep the same node.
    let registration = {
        let drag = drag.clone();
        let column = column.clone();
        let identity = scope.bond(move || card.get().id);
        reactive_distinct(identity, move |scope, id| {
            drag.card(scope, node, &column, &card.get_untracked());
            drag.placeholder(scope, column.clone(), Some(id))
        })
    };
    let preview = drag.preview;
    let open = board.clone();
    let keyboard_open = board.clone();
    let contents = reactive_distinct(card, move |scope, card| card_contents(scope, &board, card));
    let tile = glory::ui::view()
        .class(scope.bond(move || {
            let card = card.get();
            if card.lifecycle == StrandLifecycleState::Redacted {
                return "board-card board-card-redacted".to_owned();
            }
            format!(
                "event board-card kanban-card{}{}",
                if card.state.is_settled() {
                    ""
                } else {
                    " is-draft"
                },
                if preview.get().is_some_and(|(id, _)| id == card.id) {
                    " dragging-source"
                } else {
                    ""
                }
            )
        }))
        .style(scope.bond(move || {
            drag_surface::floating_style(
                preview
                    .get()
                    .and_then(|(id, r)| (id == card.get().id).then_some(r)),
            )
        }))
        .node_ref(node)
        .role(glory::render::Role::Group)
        .semantics(Some(Box::new(glory::render::Semantics {
            drag_capture: Some(glory::render::DragCapture::Threshold),
            ..Default::default()
        })))
        .name(scope.bond(move || card.get().title))
        .focus(glory::render::FocusMode::TabStop)
        .on(glory::render::EventKind::Activate, move |_| {
            let value = card.get_untracked();
            if value.lifecycle == StrandLifecycleState::Active {
                open.open_card(value);
            }
        })
        .on(glory::render::EventKind::Keyboard, move |event| {
            if let glory::render::Event::Keyboard {
                from,
                command: glory::render::KeyboardCommand::Submit,
            } = event
                && node.get_untracked() == Some(from)
                && card.get_untracked().lifecycle == StrandLifecycleState::Active
            {
                keyboard_open.open_card(card.get_untracked());
            }
        })
        .on(glory::render::EventKind::Drag, move |event| {
            let card = card.get_untracked();
            let pickup = matches!(
                event,
                glory::render::Event::Drag {
                    phase: glory::render::DragPhase::Start,
                    ..
                }
            );
            if !pickup
                || (card.lifecycle == StrandLifecycleState::Active && card.state.is_settled())
            {
                drag.event(
                    event,
                    drag_surface::DragSubject::Card(DraggedCard {
                        card_id: card.id,
                        from_rank: card.rank,
                        from_column_id: column.clone(),
                    }),
                );
            }
        })
        .fill(contents);
    Box::new(glory::ui::fragment(vec![
        registration,
        Box::new(tile) as View,
    ]))
}

fn card_contents(scope: &Scope, board: &Board, card: KanbanCard) -> View {
    if card.lifecycle == StrandLifecycleState::Redacted {
        return stack(
            "board-card-redacted-content",
            vec![
                crate::components::ui_icon("eye-off"),
                paragraph(
                    "board-card-redacted-label",
                    crate::i18n::tr("Redacted card"),
                ),
                paragraph("muted", short_protocol_id(&card.id)),
            ],
        );
    }
    let pre_join_titles = board.pre_join_titles;
    let id = card.id.clone();
    let title = card.title.clone();
    let title = scope.bond(move || kanban_title_label(&title, &id, &pre_join_titles.get()));
    let mut head = vec![Box::new(
        glory::ui::text()
            .class("entity-title board-card-title")
            .content(title),
    ) as View];
    let archive = board.clone();
    let archived = card.clone();
    head.push(Box::new(
        sapid::button()
            .unstyled()
            .class("card-archive-button")
            .name(board.app.translated(scope, "kanban.ui.archive_card"))
            .enabled(card.state.is_settled())
            .fill(crate::components::ui_icon("archive"))
            .on_press(move || archive.lifecycle_card(&archived, StrandLifecycleState::Archived)),
    ));
    let mut children = vec![line("event-head board-card-title-row", head)];
    if !card.labels.is_empty() {
        children.push(line(
            "actions board-card-labels",
            card.labels
                .iter()
                .map(|label| super::card_detail_surface::inline_label("badge", label.clone()))
                .collect(),
        ));
    }
    if !card.description.trim().is_empty() {
        children.push(paragraph(
            "muted board-card-description",
            card.description.clone(),
        ));
    }
    let mut meta = vec![];
    let actors = card_assigned_actor_ids(&card);
    if !actors.is_empty() {
        let app = board.app.clone();
        let realm = board.local_realm.clone();
        let label = scope.bond(move || {
            let _ = app.state_revision.get();
            let _ = app.locale.get();
            let names = app.state_store.read(|store| {
                let members = card_member_roster(store, &realm);
                actors
                    .iter()
                    .map(|actor| assignee_label_for_actor(store, &realm, &members, actor))
                    .collect::<Vec<_>>()
            });
            format!(
                "{}: {}",
                crate::i18n::tr("kanban.ui.assignees"),
                names.join(", ")
            )
        });
        meta.push(paragraph(
            "board-card-meta-item kanban-card-assignee",
            label,
        ));
    }
    if !card.due.trim().is_empty()
        && card.due.trim() != "—"
        && !card.due.eq_ignore_ascii_case("unscheduled")
    {
        let overdue = due_value_is_overdue(&card.due);
        meta.push(super::card_detail_surface::inline_label(
            if overdue {
                "board-card-meta-item board-card-due-overdue kanban-card-due"
            } else {
                "board-card-meta-item kanban-card-due"
            },
            format!("due {}", card.due),
        ));
        if overdue {
            meta.push(super::card_detail_surface::inline_label(
                "badge danger board-card-overdue-badge kanban-card-overdue-badge",
                "overdue",
            ));
        }
    }
    if !meta.is_empty() {
        children.push(line("card-meta board-card-meta", meta));
    }
    let app = board.app.clone();
    let state = card.state;
    let receipts = board.receipts.clone();
    let show_badge = scope.bond({
        let receipts = receipts.clone();
        let id = card.id.clone();
        move || !state.is_settled() || receipts.is_visible(&id)
    });
    let badge = reactive_distinct(show_badge, move |scope, show| {
        if show {
            if state.is_settled() {
                receipts.presented(&card.id);
            }
            crate::components::write_state::write_state_badge(
                scope,
                app.clone(),
                crate::components::WriteStateBadgeProps {
                    state: state.write_state(),
                    icon_only: Some(true),
                },
            )
        } else {
            empty()
        }
    });
    children.push(line("board-card-footer", vec![badge]));
    Box::new(glory::ui::fragment(children))
}

fn maintenance(scope: &Scope, board: Board, archived: bool) -> View {
    let columns = board.columns;
    let archived_lists_open = scope.cage(true);
    let archived_cards_open = scope.cage(true);
    let relevant_columns = scope.bond(move || {
        let mut columns = columns.get();
        columns.retain_mut(|column| {
            if column.state != SpaceContainerLifecycleState::Active {
                return true;
            }
            column.cards.retain(|card| {
                matches!(
                    card.lifecycle,
                    StrandLifecycleState::Archived | StrandLifecycleState::Unavailable
                )
            });
            !column.cards.is_empty()
        });
        columns
    });
    let state = scope.bond({
        let selected = board.controller.selected_board;
        let cleared = board.cleared_cards;
        move || {
            let slots = if archived { cleared.get() } else { Vec::new() };
            let destinations = if slots.is_empty() {
                Vec::new()
            } else {
                columns
                    .get()
                    .into_iter()
                    .filter(|c| c.state == SpaceContainerLifecycleState::Active)
                    .map(|c| (c.id, c.title))
                    .collect()
            };
            (relevant_columns.get(), selected.get(), slots, destinations)
        }
    });
    reactive_distinct(state, move |scope, data| {
        let (columns, selected, cleared, destinations) = data;
        let mut sections = vec![];
        if let Some(id) = selected
            && !cleared.is_empty()
        {
            let mut rows = vec![plain(crate::i18n::tr("kanban.cleared_cards"))];
            for (strand, title) in cleared {
                let mut items = vec![paragraph(
                    "entity-title",
                    if title.is_empty() {
                        strand.clone()
                    } else {
                        title
                    },
                )];
                for (list, name) in &destinations {
                    let target = list.clone();
                    let strand = strand.clone();
                    let id = id.clone();
                    let st = board.clone();
                    items.push(line(
                        "event-head",
                        vec![
                            plain(name.clone()),
                            action(
                                scope,
                                board.app.clone(),
                                "card-place-again",
                                "kanban.place_here",
                                "secondary",
                                board.ready,
                                move || st.place_cleared_card(&id, &strand, &target),
                            ),
                        ],
                    ));
                }
                rows.push(stack("event kanban-cleared-card", items));
            }
            sections.push(stack("kanban-cleared-cards", rows));
        }
        let unavailable = columns
            .iter()
            .flat_map(|column| column.cards.iter())
            .filter(|card| card.lifecycle == StrandLifecycleState::Unavailable)
            .cloned()
            .collect::<Vec<_>>();
        if !archived && !unavailable.is_empty() {
            sections.push(disclosure(
                scope,
                "kanban-lifecycle-unavailable",
                crate::i18n::tr("kanban.ui.canonical_lifecycle_state_is_unavailable"),
                scope.cage(true),
                Rc::new(move |_| {
                    stack(
                        "kanban-lifecycle-unavailable-list",
                        unavailable
                            .iter()
                            .map(|card| {
                                stack(
                                    "event kanban-lifecycle-unavailable-row",
                                    vec![
                                        plain(card.title.clone()),
                                        paragraph(
                                            "muted",
                                            crate::i18n::tr("kanban.ui.refresh_to_retry"),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                }),
            ));
        }
        let positions = columns
            .iter()
            .filter(|column| column.state == SpaceContainerLifecycleState::PositionUnavailable)
            .flat_map(|column| column.cards.iter().cloned())
            .collect::<Vec<_>>();
        if !archived && !positions.is_empty() {
            sections.push(disclosure(
                scope,
                "kanban-position-unavailable",
                crate::i18n::tr("kanban.ui.canonical_position_is_unavailable"),
                scope.cage(true),
                Rc::new(move |_| {
                    stack(
                        "",
                        positions
                            .iter()
                            .map(|card| {
                                stack(
                                    "event kanban-position-unavailable-row",
                                    vec![
                                        plain(card.title.clone()),
                                        paragraph(
                                            "muted",
                                            crate::i18n::tr("kanban.ui.refresh_to_retry"),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                }),
            ));
        }
        let conflicts = columns
            .iter()
            .filter(|column| column.state == SpaceContainerLifecycleState::Unavailable)
            .cloned()
            .collect::<Vec<_>>();
        if !archived && !conflicts.is_empty() {
            sections.push(disclosure(scope,"kanban-space-conflicts",crate::i18n::tr_args("kanban.ui.unavailable_lists",&[("count",conflicts.len().to_string())]),scope.cage(true),Rc::new(move|_|stack("",conflicts.iter().map(|column|stack("event",vec![paragraph("entity-title",column.id.clone()),plain(crate::i18n::tr("kanban.ui.canonical_space_state_is_unavailable_refresh_to_retry"))])).collect()))));
        }
        if !archived {
            return if sections.is_empty() {
                empty()
            } else {
                stack("kanban-maintenance", sections)
            };
        }
        let lists = columns
            .iter()
            .filter(|column| column.state == SpaceContainerLifecycleState::Archived)
            .cloned()
            .collect::<Vec<_>>();
        if !lists.is_empty() {
            let count = lists.len();
            let st = board.clone();
            sections.push(disclosure(
                scope,
                "kanban-archived-lists",
                format!(
                    "{} ({count})",
                    crate::i18n::tr("kanban.archived_lists_header")
                ),
                archived_lists_open,
                Rc::new(move |scope| {
                    stack(
                        "",
                        lists
                            .iter()
                            .map(|column| {
                                let restored = column.clone();
                                let st = st.clone();
                                stack(
                                    "event kanban-archived-list-row",
                                    vec![
                                        line(
                                            "event-head",
                                            vec![
                                                paragraph("entity-title", column.title.clone()),
                                                plain(crate::i18n::tr_args(
                                                    "kanban.ui.archived_cards",
                                                    &[("count", column.cards.len().to_string())],
                                                )),
                                            ],
                                        ),
                                        action(
                                            scope,
                                            st.app.clone(),
                                            "list-restore-button",
                                            "kanban.restore_action",
                                            "secondary",
                                            st.ready,
                                            move || st.restore_list(&restored),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                }),
            ));
        }
        let cards = columns
            .iter()
            .flat_map(|column| {
                column
                    .cards
                    .iter()
                    .filter(|card| card.lifecycle == StrandLifecycleState::Archived)
                    .cloned()
                    .map(move |card| (column.title.clone(), card))
            })
            .collect::<Vec<_>>();
        if !cards.is_empty() {
            let count = cards.len();
            let st = board.clone();
            sections.push(disclosure(
                scope,
                "kanban-archived-cards",
                format!(
                    "{} ({count})",
                    crate::i18n::tr("kanban.archived_cards_header")
                ),
                archived_cards_open,
                Rc::new(move |scope| {
                    stack(
                        "",
                        cards
                            .iter()
                            .map(|(column, card)| {
                                let restored = card.clone();
                                let st = st.clone();
                                stack(
                                    "event kanban-archived-card-row",
                                    vec![
                                        line(
                                            "event-head",
                                            vec![
                                                paragraph("entity-title", card.title.clone()),
                                                plain(column.clone()),
                                            ],
                                        ),
                                        action(
                                            scope,
                                            st.app.clone(),
                                            "card-restore-button",
                                            "kanban.restore_action",
                                            "secondary",
                                            st.ready,
                                            move || {
                                                st.lifecycle_card(
                                                    &restored,
                                                    StrandLifecycleState::Active,
                                                )
                                            },
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                }),
            ));
        }
        if sections.is_empty() {
            return paragraph(
                "muted board-archive-empty",
                board.app.translated(scope, "kanban.archive.empty"),
            );
        }
        stack("kanban-maintenance board-archive-content", sections)
    })
}

fn archive_drawer(scope: &Scope, board: Board) -> View {
    let state = board.controller.board_popover;
    let id = format!("board-archive-{}", scope.id().slot());
    #[cfg(target_arch = "wasm32")]
    let panel = sapid::drawer(id).side(sapid::DrawerSide::Right);
    // Apace supports centered dialogs but rejects side placement even while hidden.
    #[cfg(not(target_arch = "wasm32"))]
    let panel = sapid::dialog(id);
    Box::new(
        panel
            .unstyled()
            .class("board-archive-drawer")
            .show_trigger(false)
            .title(board.app.translated(scope, "kanban.archive.open"))
            .close_label(board.app.translated(scope, "common.close"))
            .close_content(|| crate::components::ui_icon("x"))
            .open(scope.bond(move || state.get() == BoardToolbarPopover::ArchivedItems))
            .on_open_change(move |open| {
                state.revise(|current| {
                    if open {
                        *current = BoardToolbarPopover::ArchivedItems;
                    } else if *current == BoardToolbarPopover::ArchivedItems {
                        *current = BoardToolbarPopover::None;
                    }
                })
            })
            .content(move || {
                let board = board.clone();
                glory::ui::widget(move |scope| maintenance(scope, board.clone(), true).build(scope))
            }),
    )
}
fn dialogs(_scope: &Scope, board: Board) -> View {
    let c = board.controller;
    let archive = {
        let board = board.clone();
        reactive(c.archive_board_confirm_open, move |scope, open| {
            if !open {
                return empty();
            }
            let columns = board.columns.get_untracked();
            let lists = columns
                .iter()
                .filter(|column| column.state == SpaceContainerLifecycleState::Active)
                .count();
            let cards = columns
                .iter()
                .filter(|column| column.state == SpaceContainerLifecycleState::Active)
                .flat_map(|column| column.cards.iter())
                .filter(|card| card.lifecycle == StrandLifecycleState::Active)
                .count();
            let scope_line = crate::i18n::tr("kanban.archive_board_confirm_scope")
                .replace("{lists}", &lists.to_string())
                .replace("{cards}", &cards.to_string());
            let submit = board.clone();
            confirmation(
                scope,
                board.app.clone(),
                "archive-board-confirm-modal",
                board
                    .app
                    .translated(scope, "kanban.archive_board_confirm_title"),
                stack(
                    "danger-confirm-modal",
                    vec![
                        stack(
                            "modal-body workflow-form",
                            vec![stack(
                                "callout danger archive-board-confirm-impact",
                                vec![
                                    paragraph("", scope_line),
                                    paragraph(
                                        "",
                                        crate::i18n::tr("kanban.archive_board_confirm_recover"),
                                    ),
                                ],
                            )],
                        ),
                        line(
                            "modal-foot",
                            vec![
                                action(
                                    scope,
                                    board.app.clone(),
                                    "archive-board-cancel-button",
                                    "kanban.archive_board_confirm_cancel",
                                    "secondary",
                                    true,
                                    move || {
                                        c.archive_board_confirm_open.revise(|value| *value = false)
                                    },
                                ),
                                action(
                                    scope,
                                    board.app.clone(),
                                    "archive-board-confirm-button",
                                    "kanban.archive_board_confirm_confirm",
                                    "destructive",
                                    true,
                                    move || submit.archive_board(),
                                ),
                            ],
                        ),
                    ],
                ),
                move || c.archive_board_confirm_open.revise(|value| *value = false),
            )
        })
    };
    let list = reactive(c.list_archive_confirm, move |scope, target| {
        let Some((id, title, count)) = target else {
            return empty();
        };
        let body = crate::i18n::tr("kanban.archive_list_confirm_body")
            .replace("{title}", &title)
            .replace("{cards}", &count.to_string());
        let submit = board.clone();
        confirmation(
            scope,
            board.app.clone(),
            "list-archive-confirm-modal",
            board
                .app
                .translated(scope, "kanban.archive_list_confirm_title"),
            stack(
                "danger-confirm-modal",
                vec![
                    paragraph("list-archive-confirm-impact", body),
                    line(
                        "modal-foot",
                        vec![
                            action(
                                scope,
                                board.app.clone(),
                                "list-archive-cancel-button",
                                "kanban.archive_list_confirm_cancel",
                                "secondary",
                                true,
                                move || c.list_archive_confirm.revise(|value| *value = None),
                            ),
                            action(
                                scope,
                                board.app.clone(),
                                "list-archive-confirm-button",
                                "kanban.archive_list_confirm_confirm",
                                "destructive",
                                true,
                                move || submit.archive_list(id.clone()),
                            ),
                        ],
                    ),
                ],
            ),
            move || c.list_archive_confirm.revise(|value| *value = None),
        )
    });
    stack("kanban-dialogs", vec![archive, list])
}
