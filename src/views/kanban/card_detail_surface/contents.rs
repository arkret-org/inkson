use super::*;

pub(super) fn detail_surface(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let c = detail.c;
    let close = detail.clone();
    let content = detail.clone();
    let current = card.clone();
    let style = scope.bond(move || {
        if c.card_detail_docked.get() {
            glory::style::Style::new()
                .width(glory::style::Length::Px(c.card_detail_dock_width.get()))
        } else {
            glory::style::Style::new()
        }
    });
    let popup = sapid::dialog("kanban-card-detail-dialog")
        .unstyled()
        .class(scope.bond(move || {
            format!(
                "card-detail-popup card-detail-modal{}",
                if c.card_detail_docked.get() {
                    " is-docked"
                } else {
                    ""
                }
            )
        }))
        .name({
            let initial = card.title.clone();
            let displayed = detail.card;
            scope.bond(move || {
                displayed
                    .get()
                    .map(|card| card.title)
                    .unwrap_or_else(|| initial.clone())
            })
        })
        .open(true)
        .show_trigger(false)
        .show_close(false)
        .style(style)
        .on_dismiss(move |_| close.close())
        .content(move || {
            let detail = content.clone();
            let card = current.clone();
            glory::prelude::widget(move |scope| {
                detail_contents(scope, detail.clone(), card.clone()).build(scope)
            })
        });
    Box::new(
        glory::prelude::view()
            .class(scope.bond(move || {
                format!(
                    "card-detail-overlay{}",
                    if c.card_detail_docked.get() {
                        " is-docked"
                    } else {
                        ""
                    }
                )
            }))
            .fill(popup),
    )
}
fn detail_contents(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let calendar_editor = calendar_editor(scope, detail.clone());
    let c = detail.c;
    let displayed = detail.card;
    let app = detail.app.clone();
    let close = detail.clone();
    let share = detail.clone();
    let card_id = card.id.clone();
    let share_button = icon(
        scope,
        &detail,
        "card-detail-share-link-button",
        "kanban.ui.copy_strand_link",
        "share",
        move || {
            share_kanban_strand_link(
                share.app.clone(),
                &strand_detail_deep_link_path_with_tab(
                    &share.context.selected_realm_id,
                    &card_id,
                    c.card_detail_tab.get_untracked(),
                ),
            )
        },
    );
    let sidebar = icon(
        scope,
        &detail,
        "card-detail-sidebar-toggle",
        "kanban.ui.show_details",
        "panel-right-open",
        move || {
            c.card_detail_sidebar_visible
                .revise(|value| *value = !*value)
        },
    );
    let dock = icon(
        scope,
        &detail,
        "card-detail-dock-toggle",
        "kanban.ui.dock_to_side",
        "minimize",
        move || {
            let next = c.card_detail_docked.revise(|value| {
                *value = !*value;
                *value
            });
            persist_card_detail_docked(next);
        },
    );
    let more = icon(
        scope,
        &detail,
        "card-detail-actions-button",
        "kanban.ui.actions",
        "more-horizontal",
        move || c.card_detail_actions_open.revise(|value| *value = !*value),
    );
    let close_button = icon(
        scope,
        &detail,
        "card-detail-close-button",
        "kanban.ui.close_card_detail",
        "x",
        move || close.close(),
    );
    let resize = Box::new(
        glory::prelude::view()
            .class("card-detail-resize-handle")
            .style(scope.bond(move || {
                glory::style::Style::new().display(if c.card_detail_docked.get() {
                    glory::style::Display::Block
                } else {
                    glory::style::Display::None
                })
            }))
            .name("Resize task details")
            .semantics(Some(Box::new(glory::render::Semantics {
                drag_capture: Some(glory::render::DragCapture::Press),
                ..Default::default()
            })))
            .on(glory::render::EventKind::Drag, move |event| {
                let glory::render::Event::Drag { phase, x, .. } = event else {
                    return;
                };
                use glory::render::DragPhase;
                match phase {
                    DragPhase::Start => {
                        c.card_detail_resizing.revise(|v| *v = true);
                        c.card_detail_resize_start_x.revise(|v| *v = x);
                        c.card_detail_resize_start_width
                            .revise(|v| *v = c.card_detail_dock_width.get_untracked());
                    }
                    DragPhase::Move => {
                        if c.card_detail_resizing.get_untracked() {
                            let next = (c.card_detail_resize_start_width.get_untracked()
                                + c.card_detail_resize_start_x.get_untracked()
                                - x)
                                .clamp(CARD_DETAIL_DOCK_WIDTH_MIN, CARD_DETAIL_DOCK_WIDTH_MAX);
                            c.card_detail_dock_width.revise(|v| *v = next);
                        }
                    }
                    DragPhase::Drop => {
                        c.card_detail_resizing.revise(|v| *v = false);
                        persist_card_detail_dock_width(c.card_detail_dock_width.get_untracked());
                    }
                    DragPhase::Cancel => {
                        c.card_detail_resizing.revise(|v| *v = false);
                    }
                }
            })
            .style(scope.bond(move || {
                glory::style::Style::new().display(if c.card_detail_docked.get() {
                    glory::style::Display::Block
                } else {
                    glory::style::Display::None
                })
            })),
    ) as View;
    let menu = {
        let detail = detail.clone();
        reactive(
            scope.bond(move || {
                (
                    c.card_detail_actions_open.get(),
                    c.editing_card_detail.get()
                        && c.card_edit_scope.get() == CardEditScope::Metadata,
                )
            }),
            move |scope, (open, editing)| {
                if !open {
                    return empty();
                }
                if editing {
                    return stack(
                        "card-detail-actions-menu card-detail-action-menu is-editing",
                        vec![
                            stack(
                                "card-detail-action-menu-field",
                                vec![input(
                                    scope,
                                    detail.app.clone(),
                                    "card-detail-labels-input",
                                    "kanban.ui.labels",
                                    c.card_edit_labels,
                                    true,
                                )],
                            ),
                            stack(
                                "card-detail-action-menu-field",
                                vec![input(
                                    scope,
                                    detail.app.clone(),
                                    "card-detail-due-input",
                                    "kanban.ui.due",
                                    c.card_edit_due,
                                    true,
                                )],
                            ),
                        ],
                    );
                }
                let edit = detail.clone();
                let ready = scope.bond(move || {
                    c.selected_card
                        .get()
                        .is_some_and(|card| card_detail_edit_ready(&card))
                });
                let mut actions = vec![action(
                    scope,
                    detail.app.clone(),
                    "card-detail-menu-edit-button",
                    "common.edit",
                    "secondary card-detail-action-menu-item",
                    ready,
                    move || edit.begin(CardEditScope::Metadata, None),
                )];
                if let Some(card) = c.selected_card.get_untracked()
                    && matches!(
                        card.lifecycle,
                        StrandLifecycleState::Active | StrandLifecycleState::Archived
                    )
                {
                    let restore = card.lifecycle == StrandLifecycleState::Archived;
                    let target = if restore {
                        StrandLifecycleState::Active
                    } else {
                        StrandLifecycleState::Archived
                    };
                    if !restore && detail.observed_position().is_some() {
                        let target = detail.clone();
                        actions.push(action(
                            scope,
                            detail.app.clone(),
                            "card-detail-unplace-button",
                            "kanban.remove_from_board",
                            "secondary card-detail-action-menu-item",
                            ready,
                            move || target.clear_position(),
                        ));
                    }
                    let lifecycle = detail.clone();
                    actions.push(action(
                        scope,
                        detail.app.clone(),
                        if restore {
                            "card-detail-restore-button"
                        } else {
                            "card-detail-archive-button"
                        },
                        if restore {
                            "kanban.restore_action"
                        } else {
                            "kanban.archive_action"
                        },
                        "secondary card-detail-action-menu-item",
                        ready,
                        move || lifecycle.lifecycle(target),
                    ));
                }
                stack("card-detail-actions-menu card-detail-action-menu", actions)
            },
        )
    };
    let summary = {
        let detail = detail.clone();
        let card = card.clone();
        reactive(
            scope.bond(move || {
                let editing = c.editing_card_detail.get();
                let kind = c.card_edit_scope.get();
                let card = if editing
                    && matches!(kind, CardEditScope::Summary | CardEditScope::Metadata)
                {
                    None
                } else {
                    displayed.get()
                };
                (editing, kind, card)
            }),
            move |scope, (editing, kind, current)| {
                let card = current.unwrap_or_else(|| card.clone());
                if editing && matches!(kind, CardEditScope::Summary | CardEditScope::Metadata) {
                    let save = detail.clone();
                    let cancel = detail.clone();
                    if kind == CardEditScope::Summary {
                        return stack(
                            "workflow-form card-detail-summary-editor",
                            vec![
                                field(
                                    scope,
                                    detail.app.clone(),
                                    "card-detail-summary-input",
                                    "kanban.ui.summary",
                                    c.card_edit_description,
                                    true,
                                    true,
                                    move |next| c.card_edit_description.revise(|v| *v = next),
                                ),
                                edit_actions(
                                    scope,
                                    detail.app.clone(),
                                    c.card_detail_edit_status,
                                    detail.save_ready(scope),
                                    move || save.save(),
                                    move || cancel.cancel(),
                                ),
                            ],
                        );
                    }
                    stack(
                        "workflow-form card-detail-section card-detail-edit-form",
                        vec![
                            line(
                                "card-detail-section-head",
                                vec![line(
                                    "card-detail-section-title",
                                    vec![
                                        crate::components::ui_icon("file"),
                                        plain(detail.app.translated(scope, "common.edit")),
                                    ],
                                )],
                            ),
                            input(
                                scope,
                                detail.app.clone(),
                                "card-detail-title-input",
                                "kanban.ui.card_title",
                                c.card_edit_title,
                                true,
                            ),
                            field(
                                scope,
                                detail.app.clone(),
                                "card-detail-summary-input",
                                "kanban.ui.summary",
                                c.card_edit_description,
                                true,
                                true,
                                move |next| c.card_edit_description.revise(|v| *v = next),
                            ),
                            input(
                                scope,
                                detail.app.clone(),
                                "card-detail-edit-labels",
                                "kanban.ui.labels",
                                c.card_edit_labels,
                                true,
                            ),
                            edit_actions(
                                scope,
                                detail.app.clone(),
                                c.card_detail_edit_status,
                                detail.save_ready(scope),
                                move || save.save(),
                                move || cancel.cancel(),
                            ),
                        ],
                    )
                } else {
                    let edit = detail.clone();
                    if card_summary_text(&card.description).is_empty() {
                        return line(
                            "card-detail-summary-add",
                            vec![action(
                                scope,
                                detail.app.clone(),
                                "card-detail-edit-button",
                                "kanban.ui.add_summary",
                                "btn ghost card-detail-mini-action",
                                card_detail_edit_ready(&card),
                                move || edit.begin(CardEditScope::Summary, None),
                            )],
                        );
                    }
                    stack(
                        "card-detail-section card-detail-summary-section",
                        vec![
                            line(
                                "card-detail-section-head",
                                vec![
                                    line(
                                        "card-detail-section-title",
                                        vec![
                                            crate::components::ui_icon("file"),
                                            plain(
                                                detail.app.translated(scope, "kanban.ui.summary"),
                                            ),
                                        ],
                                    ),
                                    action(
                                        scope,
                                        detail.app.clone(),
                                        "card-detail-edit-button",
                                        "kanban.ui.edit_summary",
                                        "secondary card-detail-mini-action card-detail-edit-action",
                                        card_detail_edit_ready(&card),
                                        move || edit.begin(CardEditScope::Summary, None),
                                    ),
                                ],
                            ),
                            paragraph(
                                "card-detail-summary card-summary",
                                card_summary_text(&card.description),
                            ),
                        ],
                    )
                }
            },
        )
    };
    let mut tabs = vec![];
    for (tab, key, label) in [
        (
            CardDetailContentTab::Description,
            "card-detail-tab-description",
            "kanban.ui.description",
        ),
        (
            CardDetailContentTab::Synthesis,
            "card-detail-tab-synthesis",
            "kanban.ui.synthesis",
        ),
        (
            CardDetailContentTab::Discussion,
            "card-detail-tab-discussion",
            "kanban.ui.discussion",
        ),
    ] {
        let detail = detail.clone();
        tabs.push(Box::new(
            glory::ui::button()
                .class(scope.bond(move || {
                    format!(
                        "card-detail-tab {key}{}",
                        if c.card_detail_tab.get() == tab {
                            " active"
                        } else {
                            ""
                        }
                    )
                }))
                .label(app.translated(scope, label))
                .semantics(scope.bond(move || {
                    Some(Box::new(glory::render::Semantics {
                        tab: true,
                        selected: Some(c.card_detail_tab.get() == tab),
                        ..Default::default()
                    }))
                }))
                .on(glory::render::EventKind::Activate, move |_| detail.tab(tab)),
        ) as View);
    }
    let narrative = narrative(scope, detail.clone(), card.clone());
    let discussion = {
        let detail = detail.clone();
        let initial_strand_id = card.primary_strand_id.clone();
        let suspended = discussion_suspended(scope, c.selected_card, initial_strand_id.clone());
        let started = scope.cage(false);
        let target = initial_strand_id.clone();
        scope.effect(move || {
            if c.card_detail_discussion_mounted_for.get().as_deref() == Some(target.as_str())
                && !suspended.get()
                && !started.get_untracked()
            {
                started.revise(|value| *value = true);
            }
        });
        let target = initial_strand_id.clone();
        let visible = scope.bond(move || {
            if started.get() {
                (true, false)
            } else {
                (
                    false,
                    c.card_detail_discussion_mounted_for.get().as_deref() == Some(target.as_str()),
                )
            }
        });
        crate::presentation::widgets::reactive_distinct(
            visible,
            move |scope, (started, requested)| {
                if !started {
                    return if requested {
                        paragraph("card-detail-empty card-discussion-pending-target",detail.app.translated(scope,"kanban.ui.discussion_will_be_available_when_this_card_finishes_syncing"))
                    } else {
                        empty()
                    };
                }
                let initial_strand_id = initial_strand_id.clone();
                let chat = crate::views::chat::chat_panel(
                    scope,
                    detail.app.clone(),
                    crate::views::chat::ChatPanelProps {
                        route_pinned: true,
                        selected_realm_id: detail.context.selected_realm_id.clone(),
                        initial_strand_id,
                        embedded: true,
                        source_suspended: suspended.into(),
                        direct_mode: false,
                        direct_peer_id: String::new(),
                        sidecar_session: None,
                        focus_message_id: String::new(),
                        mention_insert_request: Some(detail.mentions),
                    },
                );
                Box::new(
                    glory::prelude::view()
                        .class(scope.bond(move || {
                            format!(
                                "card-detail-discussion-panel card-discussion-panel{}",
                                if c.card_detail_tab.get() == CardDetailContentTab::Discussion {
                                    ""
                                } else {
                                    " is-hidden"
                                }
                            )
                        }))
                        .style(scope.bond(move || {
                            glory::style::Style::new().display(
                                if c.card_detail_tab.get() == CardDetailContentTab::Discussion {
                                    glory::style::Display::Block
                                } else {
                                    glory::style::Display::None
                                },
                            )
                        }))
                        .fill(chat),
                )
            },
        )
    };
    let right = sidebar_view(scope, detail.clone(), card.clone());
    let title = {
        let detail = detail.clone();
        let initial = card.clone();
        let security = detail.context.selected_scope_security_encrypted;
        let pre_join_titles = detail.context.pre_join_titles;
        reactive(
            scope.bond(move || (displayed.get(), security.get(), pre_join_titles.get())),
            move |scope, (current, inherited, pre_join_titles)| {
                let card = current.unwrap_or_else(|| initial.clone());
                let encrypted = card.security_encrypted.or(inherited);
                let mut badges = vec![crate::components::write_state_badge(
                    scope,
                    detail.app.clone(),
                    crate::components::WriteStateBadgeProps {
                        state: card.state.write_state(),
                        icon_only: None,
                    },
                )];
                badges.extend(
                    card.labels
                        .iter()
                        .map(|label| paragraph("badge", label.clone())),
                );
                stack(
                    "card-detail-title-block",
                    vec![line(
                        "card-detail-title-row",
                        vec![
                            crate::components::security_state_badge(
                                scope,
                                detail.app.clone(),
                                crate::components::SecurityStateBadgeProps {
                                    encrypted: encrypted.unwrap_or(true),
                                    compact: true,
                                    test_id: Some("strand-detail-security-state".into()),
                                    unknown: encrypted.is_none(),
                                },
                            ),
                            heading(
                                2,
                                "",
                                kanban_title_label(&card.title, &card.id, &pre_join_titles),
                            ),
                            line("card-detail-title-meta", badges),
                        ],
                    )],
                )
            },
        )
    };
    Box::new(glory::prelude::group().fill(vec![
            resize,
            line(
                "card-detail-header",
                vec![
                    title,
                    line(
                        "card-detail-header-actions",
                        vec![
                            share_button,
                            sidebar,
                            dock,
                            stack("card-detail-action-menu-wrap", vec![more, menu]),
                            close_button,
                        ],
                    ),
                ],
            ),
            Box::new(
                glory::prelude::view()
                    .class(scope.bond(move || {
                        if c.card_detail_sidebar_visible.get() {
                            "card-detail-layout"
                        } else {
                            "card-detail-layout no-sidebar"
                        }
                        .to_owned()
                    }))
                    .fill(vec![
                        stack(
                            "card-detail-main",
                            vec![
                                summary,
                                stack(
                                    "card-detail-section card-detail-tabs-section",
                                    vec![
                                        Box::new(
                                            glory::ui::view()
                                                .role(glory::render::Role::TabList)
                                                .class("card-detail-tabs")
                                                .fill(tabs),
                                        ),
                                        narrative,
                                        discussion,
                                    ],
                                ),
                            ],
                        ),
                        right,
                    ]),
            ),
            calendar_editor,
        ]))
}

pub(super) fn render_body(scope: &Scope, app: Rc<InksonContext>, body: &str) -> View {
    let blocks = crate::content::renderer::parse_message_body(body);
    crate::content::render_blocks(scope, app, &blocks)
}
