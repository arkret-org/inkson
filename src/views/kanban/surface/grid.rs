use super::*;

pub(super) fn board_grid(scope: &Scope, board: Board, add_list: View) -> View {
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

pub(super) fn column_view(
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
