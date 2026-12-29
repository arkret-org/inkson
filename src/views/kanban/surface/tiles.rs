use super::*;

pub(super) fn card_tile(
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

pub(super) fn card_contents(scope: &Scope, board: &Board, card: KanbanCard) -> View {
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
            .enabled(card.state.is_settled() && card.authoring_basis.is_some())
            .fill(crate::components::ui_icon("archive"))
            .on_press(move || archive.lifecycle_card(&archived, StrandLifecycleState::Archived)),
    ));
    let mut children = vec![line("event-head board-card-title-row", head)];
    if !card.labels.is_empty() {
        children.push(line(
            "actions board-card-labels",
            card.labels
                .iter()
                .map(|label| {
                    super::super::card_detail_surface::inline_label("badge", label.clone())
                })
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
        meta.push(super::super::card_detail_surface::inline_label(
            if overdue {
                "board-card-meta-item board-card-due-overdue kanban-card-due"
            } else {
                "board-card-meta-item kanban-card-due"
            },
            format!("due {}", card.due),
        ));
        if overdue {
            meta.push(super::super::card_detail_surface::inline_label(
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
