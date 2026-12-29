use super::*;

pub(super) fn maintenance(scope: &Scope, board: Board, archived: bool) -> View {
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
                    // Share one selected current view across all drawer rows.
                    let board = st.clone();
                    let current = scope.bond(move || {
                        let _ = board.app.state_revision.get();
                        let _ = board.app.realm_live_epoch.get();
                        if !board.ready.get() {
                            return None;
                        }
                        board
                            .app
                            .state_store
                            .read(|store| lifecycle_current_view(store, &board.realm).map(Rc::new))
                    });
                    stack(
                        "",
                        cards
                            .iter()
                            .map(|(column, card)| {
                                let restored = card.clone();
                                let source = card.clone();
                                let restore_ready = scope.bond(move || {
                                    current.get().is_some_and(|view| {
                                        strand_lifecycle_commit(
                                            &view,
                                            &source,
                                            StrandLifecycleState::Active,
                                        )
                                        .is_some()
                                    })
                                });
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
                                            restore_ready,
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

pub(super) fn archive_drawer(scope: &Scope, board: Board) -> View {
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
