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

pub(super) fn selector_in_header(
    app: &InksonContext,
    label: View,
    selector: View,
    actions: View,
) -> View {
    let mut controls = Some(line("board-space-selector", vec![label, selector, actions]));
    Box::new(
        sapid::portal(&app.workspace_navigation.header_portals, "board-selector")
            .content(move || controls.take().unwrap_or_else(empty)),
    )
}

pub(super) fn board_actions(
    scope: &Scope,
    app: Rc<InksonContext>,
    state: Cage<BoardToolbarPopover>,
    can_manage: impl Into<glory::Vary<bool>>,
    can_archive: impl Into<glory::Vary<bool>>,
    mut archive: impl FnMut() + 'static,
) -> View {
    line(
        "board-selector-actions",
        vec![
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("board-header-action board-new-item")
                    .name(app.translated(scope, "kanban.ui.new_board"))
                    .fill(crate::components::ui_icon("plus"))
                    .on_press(move || {
                        state.revise(|value| *value = BoardToolbarPopover::CreateBoard)
                    }),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("board-header-action board-manage")
                    .name(app.translated(scope, "kanban.ui.manage_boards"))
                    .enabled(can_manage)
                    .fill(crate::components::ui_icon("menu"))
                    .on_press(move || {
                        state.revise(|value| *value = BoardToolbarPopover::ManageBoards)
                    }),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("board-header-action archive-board-button")
                    .name(app.translated(scope, "kanban.archive_board_action"))
                    .enabled(can_archive)
                    .fill(crate::components::ui_icon("archive"))
                    .on_press(move || {
                        state.revise(|value| *value = BoardToolbarPopover::None);
                        archive();
                    }),
            ),
        ],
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

fn board_allowed(scope: &Scope, board: Board) -> View {
    let app = board.app.clone();
    let c = board.controller;
    let pending_boards = scope.bond({
        let board = board.clone();
        move || {
            board.app.state_revision.get();
            board.app.state_store.read(|store| {
                store.with_unoverlaid_account_fields(|state| {
                    pending_board_creates_from_ops(&state.raw_operations, &board.local_realm)
                })
            })
        }
    });
    let selector = {
        let board = board.clone();
        let options = scope.bond(move || c.board_space_options.get());
        reactive_distinct(options, move |scope, options| {
            let keys = options
                .iter()
                .map(|option| option.id.clone())
                .collect::<Vec<_>>();
            let selected = scope.bond(move || {
                c.selected_board
                    .get()
                    .and_then(|id| keys.iter().position(|key| *key == id))
                    .map(|index| format!("board-{index}"))
            });
            let select_board = board.clone();
            Box::new(
                glory::ui::view().class("board-select").fill(
                    sapid::select(format!("board-selector-{}", scope.id().slot()))
                        .unstyled()
                        .class("select")
                        .name(board.app.translated(scope, "kanban.ui.switch_board"))
                        .placeholder(board.app.tr("kanban.ui.select_board"))
                        .popup_placement(
                            sapid::AnchorPlacement::new(
                                sapid::AnchorSide::Bottom,
                                sapid::AnchorAlign::Start,
                            )
                            .gap(4.0),
                        )
                        .enabled(!options.is_empty())
                        .value(selected)
                        .open(scope.bond(move || {
                            c.board_popover.get() == BoardToolbarPopover::SelectBoard
                        }))
                        .on_open_change(move |open| {
                            c.board_popover.revise(|state| {
                                if open {
                                    *state = BoardToolbarPopover::SelectBoard;
                                } else if *state == BoardToolbarPopover::SelectBoard {
                                    *state = BoardToolbarPopover::None;
                                }
                            })
                        })
                        .options(options.iter().enumerate().map(|(index, option)| {
                            sapid::select_option(
                                format!("board-{index}"),
                                kanban_title_label(
                                    &option.title,
                                    option.id.as_str(),
                                    &board.app.tr("kanban.title_pending"),
                                ),
                            )
                        }))
                        .on_value_change(move |next| {
                            if let Some(option) = next
                                .and_then(|key| {
                                    key.strip_prefix("board-")
                                        .and_then(|index| index.parse::<usize>().ok())
                                })
                                .and_then(|index| options.get(index))
                            {
                                select_board.select(Some(option.id.clone()));
                            }
                        }),
                ),
            ) as View
        })
    };
    let management = {
        let board = board.clone();
        reactive_distinct(c.board_popover, move |scope, state| {
            if state != BoardToolbarPopover::ManageBoards {
                return empty();
            }
            let app = board.app.clone();
            let content = {
                let ready = board.ready;
                let source = scope.bond(move || {
                    (
                        c.board_space_options.get(),
                        pending_boards.get(),
                        ready.get(),
                    )
                });
                let board = board.clone();
                reactive_distinct(source, move |scope, (options, pending, writable)| {
                    let reorderable = writable && options.len() > 1;
                    let mut rows = Vec::new();
                    let drag = drag_surface::BoardDrag::new(scope, board.clone());
                    rows.extend(options.into_iter().map(|option| {
                        let label = kanban_title_label(
                            &option.title,
                            option.id.as_str(),
                            &crate::i18n::tr("kanban.title_pending"),
                        );
                        let id = option.id.clone();
                        let row_id = id.clone();
                        let node = scope.cage(None);
                        drag.board_row(scope, node, id.clone());
                        let target = drag.board_target;
                        let mut controls: Vec<View> = Vec::new();
                        if option.state == SpaceContainerLifecycleState::Active && reorderable {
                            let drag = drag.clone();
                            controls.push(Box::new(
                                glory::prelude::view()
                                    .class("board-order-grip")
                                    .name(format!(
                                        "{} {}",
                                        crate::i18n::tr("kanban.ui.move_board"),
                                        label
                                    ))
                                    .semantics(Some(Box::new(glory::render::Semantics {
                                        drag_capture: Some(glory::render::DragCapture::Press),
                                        ..Default::default()
                                    })))
                                    .fill(crate::components::ui_icon("menu"))
                                    .on(glory::render::EventKind::Drag, move |event| {
                                        drag.event(
                                            event,
                                            drag_surface::DragSubject::Board(id.clone()),
                                        );
                                    }),
                            ));
                        }
                        controls.push(super::card_detail_surface::inline_label(
                            "board-management-name",
                            label,
                        ));
                        Box::new(
                            glory::ui::view()
                                .node_ref(node)
                                .class(scope.bond(move || {
                                    match target.get() {
                                        Some((id, true)) if id == row_id => {
                                            "board-order-row drop-after"
                                        }
                                        Some((id, false)) if id == row_id => {
                                            "board-order-row drop-before"
                                        }
                                        _ => "board-order-row",
                                    }
                                    .to_owned()
                                }))
                                .fill(controls),
                        ) as View
                    }));
                    for pending in pending {
                        let retry = board.clone();
                        let ready = board.ready;
                        let retryable = pending.is_retryable();
                        let operation_id = pending.operation_id.clone();
                        let mut label = format!("{} ({})", pending.title, pending.status_hint());
                        if retryable {
                            label.push_str(&format!(
                                " · {}",
                                crate::i18n::tr("kanban.create.retry")
                            ));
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
                    stack("board-management-panel", rows)
                })
            };
            confirmation(
                scope,
                app.clone(),
                "board-management-dialog",
                app.translated(scope, "kanban.ui.manage_boards"),
                content,
                move || {
                    c.board_popover
                        .revise(|value| *value = BoardToolbarPopover::None)
                },
            )
        })
    };
    let add_list = {
        let board = board.clone();
        let active = scope
            .bond(move || c.selected_board.get().is_some() || !pending_boards.get().is_empty());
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
    let ready = board.ready;
    let header = selector_in_header(
        &app,
        super::card_detail_surface::inline_label(
            "board-select-label",
            app.translated(scope, "kanban.board_header"),
        ),
        selector,
        board_actions(
            scope,
            app.clone(),
            c.board_popover,
            scope.bond(move || {
                !c.board_space_options.get().is_empty() || !pending_boards.get().is_empty()
            }),
            scope.bond(move || ready.get() && c.selected_board.get().is_some()),
            move || c.archive_board_confirm_open.revise(|value| *value = true),
        ),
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
    let maintenance = maintenance(scope, board.clone());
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
            selected_scope_security_encrypted: board.security,
        },
    );
    stack(
        "timeline kanban-panel",
        vec![
            header,
            create_panel,
            management,
            status,
            grid,
            maintenance,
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
            if !active.get().is_empty() {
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
                let mut content = vec![plain(
                    pending
                        .error
                        .clone()
                        .unwrap_or_else(|| board.app.tr(message)),
                )];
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
                return empty();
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
        kanban_title_label(
            &column.title,
            &column.id,
            &crate::i18n::tr("kanban.title_pending"),
        )
    });
    let grip = Box::new(
        glory::ui::view()
            .class("column-drag-handle")
            .fill(crate::components::ui_icon("grip-vertical")),
    ) as View;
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
                    line("board-column-title", vec![grip, title_view]),
                    paragraph("badge", count),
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
    let archive = action(
        scope,
        board.app.clone(),
        "list-archive-button",
        "kanban.archive_action",
        "secondary kanban-inline-action",
        board.ready,
        move || {
            let current = column.get_untracked();
            let count = current
                .cards
                .iter()
                .filter(|card| card.lifecycle == StrandLifecycleState::Active)
                .count();
            c.list_archive_confirm
                .revise(|value| *value = Some((current.id, current.title, count)));
        },
    );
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
            .fill(vec![header, cards, tail, composer, archive]),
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
    let grip = Box::new(
        glory::ui::view()
            .class("board-card-drag-handle")
            .name(format!("Move task {}", card.title))
            .fill(crate::components::ui_icon("grip-vertical")),
    ) as View;
    let title = kanban_title_label(
        &card.title,
        &card.id,
        &crate::i18n::tr("kanban.title_pending"),
    );
    let mut head = vec![Box::new(
        glory::ui::text()
            .class("entity-title board-card-title")
            .content(title.clone()),
    ) as View];
    if !card.state.is_settled() {
        head.push(super::card_detail_surface::inline_label(
            "badge blue board-card-draft-badge kanban-card-draft-badge",
            crate::i18n::tr("kanban.card.draft"),
        ));
    }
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
    if !card.assignee.trim().is_empty() && card.assignee.trim() != "—" {
        let actors = card_assigned_actor_ids(&card);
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
    children.push(line("board-card-footer", vec![badge, grip]));
    Box::new(glory::ui::fragment(children))
}

fn maintenance(scope: &Scope, board: Board) -> View {
    let columns = board.columns;
    let archived_lists_open = scope.cage(false);
    let archived_cards_open = scope.cage(false);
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
    reactive_distinct(relevant_columns, move |scope, columns| {
        let mut sections = vec![];
        let unavailable = columns
            .iter()
            .flat_map(|column| column.cards.iter())
            .filter(|card| card.lifecycle == StrandLifecycleState::Unavailable)
            .cloned()
            .collect::<Vec<_>>();
        if !unavailable.is_empty() {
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
        if !positions.is_empty() {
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
        if !conflicts.is_empty() {
            sections.push(disclosure(scope,"kanban-space-conflicts",crate::i18n::tr_args("kanban.ui.unavailable_lists",&[("count",conflicts.len().to_string())]),scope.cage(true),Rc::new(move|_|stack("",conflicts.iter().map(|column|stack("event",vec![paragraph("entity-title",column.id.clone()),plain(crate::i18n::tr("kanban.ui.canonical_space_state_is_unavailable_refresh_to_retry"))])).collect()))));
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
                                                    "kanban.ui.list_card_count",
                                                    &[
                                                        ("rank", column.rank.clone()),
                                                        ("count", column.cards.len().to_string()),
                                                    ],
                                                )),
                                            ],
                                        ),
                                        action(
                                            scope,
                                            st.app.clone(),
                                            "list-restore-button",
                                            "kanban.restore_action",
                                            "secondary",
                                            true,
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
                                            true,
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
            return empty();
        }
        stack("kanban-maintenance", sections)
    })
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
