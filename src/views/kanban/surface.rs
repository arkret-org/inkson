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

mod maintenance;
use maintenance::{archive_drawer, maintenance};

mod tiles;
use tiles::card_tile;

mod grid;
use grid::board_grid;

mod management;
#[cfg(all(test, not(target_arch = "wasm32")))]
use management::board_allowed;
pub(super) use management::{board_management, board_surface};
