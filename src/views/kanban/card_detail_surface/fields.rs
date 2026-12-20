use super::*;

pub(super) fn details_fields(
    scope: &Scope,
    detail: Detail,
    card: KanbanCard,
    realm: String,
    rows: Vec<crate::views::member_display::RealmMemberRow>,
) -> View {
    let c = detail.c;
    let assigned = card_assigned_actor_ids(&card);
    let names = detail.app.state_store.read(|store| {
        assigned
            .iter()
            .map(|actor| {
                (
                    actor.clone(),
                    assignee_label_for_actor(store, &realm, &rows, actor),
                )
            })
            .collect::<Vec<_>>()
    });
    let pick = detail.clone();
    let mut row = vec![line(
        "assignee-chip-list",
        names
            .into_iter()
            .map(|(actor, label)| {
                line(
                    "assignee-chip",
                    vec![
                        assignee_avatar(scope, detail.app.clone(), &actor, &label),
                        inline_label("assignee-chip-label", label),
                    ],
                )
            })
            .collect(),
    )];
    let mut add_children = vec![crate::components::ui_icon("plus")];
    if assigned.is_empty() {
        add_children.push(plain(
            detail.app.translated(scope, "kanban.ui.add_assignees"),
        ));
    }
    row.push(Box::new(
        sapid::button()
            .unstyled()
            .class(if assigned.is_empty() {
                "assignee-add assignee-add-empty card-detail-assignee-add"
            } else {
                "assignee-add card-detail-assignee-add"
            })
            .name(detail.app.translated(scope, "kanban.ui.add_assignees"))
            .enabled(card_detail_edit_ready(&card))
            .fill(add_children)
            .on_press(move || {
                let Some(current) = c.selected_card.get_untracked() else {
                    return;
                };
                let chosen = card_assigned_actor_ids(&current).into_iter().collect();
                c.assignee_picker_dirty.revise(|dirty| *dirty = false);
                c.assignee_selected_actor_ids
                    .revise(|value| *value = chosen);
                c.assignee_filter.revise(String::clear);
                c.assignee_edit_status.revise(String::clear);
                c.assignee_picker_open.revise(|value| *value = !*value);
            }),
    ));
    if !assigned.is_empty() {
        let clear = detail.clone();
        row.push(Box::new(
            sapid::button()
                .unstyled()
                .class("assignee-add assignee-clear")
                .name(detail.app.translated(scope, "kanban.ui.clear_assignees"))
                .enabled(card_detail_edit_ready(&card))
                .fill(crate::components::ui_icon("x"))
                .on_press(move || {
                    c.assignee_selected_actor_ids.revise(BTreeSet::clear);
                    clear.assignees();
                }),
        ));
    }
    let assignees = stack(
        "assignee-editor card-detail-assignees",
        vec![
            line("assignee-chip-row", row),
            assignee_picker(scope, pick, realm),
        ],
    );
    let due = card.due.clone();
    let due_editor = due_picker(scope, detail.clone());
    let has_due = !due.trim().is_empty();
    let mut due_children = Vec::new();
    if has_due {
        due_children.push(inline_label("due-pill due-date-value", due.clone()));
    }
    let mut trigger_content = vec![crate::components::ui_icon("calendar")];
    if !has_due {
        trigger_content.push(plain(
            detail.app.translated(scope, "kanban.ui.add_due_date"),
        ));
    }
    due_children.push(Box::new(
        sapid::button()
            .unstyled()
            .class(if has_due {
                "due-edit-button card-detail-due-trigger"
            } else {
                "due-add-button card-detail-due-trigger"
            })
            .name(detail.app.translated(
                scope,
                if has_due {
                    "kanban.ui.edit_due_date"
                } else {
                    "kanban.ui.add_due_date"
                },
            ))
            .enabled(card_detail_edit_ready(&card))
            .fill(trigger_content)
            .on_press(move || {
                c.due_edit_value.revise(|v| *v = due.clone());
                c.due_calendar_month
                    .revise(|v| *v = due_calendar_month_for_value(&due));
                c.due_edit_status.revise(String::clear);
                c.due_picker_open.revise(|v| *v = true);
            }),
    ));
    if has_due {
        let clear = detail.clone();
        due_children.push(Box::new(
            sapid::button()
                .unstyled()
                .class("due-edit-button due-clear-button")
                .name(detail.app.translated(scope, "kanban.ui.clear_due_date"))
                .enabled(card_detail_edit_ready(&card))
                .fill(crate::components::ui_icon("x"))
                .on_press(move || clear.due(String::new())),
        ));
    }
    due_children.push(due_editor);
    let due_view = line("due-editor card-detail-due", due_children);
    let mut labels = card
        .labels
        .iter()
        .map(|label| paragraph("card-label", label.clone()))
        .collect::<Vec<_>>();
    if labels.is_empty() {
        let edit = detail.clone();
        labels.push(action(
            scope,
            detail.app.clone(),
            "card-detail-add-labels",
            "kanban.ui.add_labels",
            "btn ghost card-detail-mini-action",
            card_detail_edit_ready(&card),
            move || edit.begin(CardEditScope::Metadata, None),
        ));
    }
    let access = vec![
        side_field("kanban.ui.strand_id", strand_identity(scope, &card.id)),
        side_field(
            "kanban.ui.security",
            crate::components::security_state_badge(
                scope,
                detail.app.clone(),
                crate::components::SecurityStateBadgeProps {
                    encrypted: card.security_encrypted.unwrap_or(true),
                    compact: false,
                    test_id: Some("card-detail-security-badge".into()),
                    unknown: card.security_encrypted.is_none(),
                },
            ),
        ),
        side_field(
            "kanban.ui.discussion_scope",
            paragraph("", card.external_visibility.clone()),
        ),
    ];
    let strand_id_for_controls = card.primary_strand_id.clone();
    let realm_id_for_controls = detail.context.selected_realm_id.clone();
    let board_id_for_controls = detail
        .c
        .selected_board
        .get_untracked()
        .map(|board| board.to_string());
    let workflow_snapshot = detail.app.state_store.read(|store| {
        crate::components::strand_controls::read_strand_workflow_snapshot(
            store,
            &realm_id_for_controls,
            &strand_id_for_controls,
        )
    });
    let mut access = Some(field_group("kanban.ui.access_technical", access));
    stack(
        "card-detail-side-fields card-fields",
        vec![
            field_group(
                "kanban.ui.people_time",
                vec![
                    side_field("kanban.ui.assignees", assignees),
                    side_field("kanban.ui.due", due_view),
                    side_field(
                        "kanban.ui.calendar",
                        calendar_view(scope, detail.clone(), card),
                    ),
                ],
            ),
            field_group(
                "kanban.ui.status_labels",
                vec![
                    side_field(
                        "strand.stage.title",
                        crate::components::strand_controls::strand_stage_selector(
                            scope,
                            detail.app.clone(),
                            realm_id_for_controls.clone(),
                            strand_id_for_controls.clone(),
                            workflow_snapshot.stage,
                        ),
                    ),
                    side_field(
                        "strand.track.title",
                        crate::components::strand_controls::strand_track_controls(
                            scope,
                            detail.app.clone(),
                            realm_id_for_controls.clone(),
                            strand_id_for_controls.clone(),
                            workflow_snapshot.discussion_enabled,
                            workflow_snapshot.synthesis_enabled,
                            workflow_snapshot.primary_track,
                        ),
                    ),
                    side_field("kanban.ui.labels", line("card-labels", labels)),
                ],
            ),
            stack(
                "card-detail-field-group",
                vec![
                    heading(
                        4,
                        "card-detail-field-group-title",
                        crate::i18n::tr("strand.relation.title"),
                    ),
                    crate::components::strand_controls::strand_relations_section(
                        scope,
                        detail.app.clone(),
                        realm_id_for_controls,
                        strand_id_for_controls,
                        workflow_snapshot.relations,
                        board_id_for_controls,
                    ),
                ],
            ),
            Box::new(
                sapid::collapsible(format!("card-access-{}", scope.id().slot()))
                    .unstyled()
                    .class("card-detail-access")
                    .label(detail.app.translated(scope, "kanban.ui.access_technical"))
                    .default_open(false)
                    .content_policy(sapid::ContentPolicy::KeepMounted)
                    .content(move || access.take().unwrap_or_else(empty)),
            ),
        ],
    )
}
fn field_group(title: &str, fields: Vec<View>) -> View {
    stack(
        "card-detail-field-group",
        vec![
            heading(4, "card-detail-field-group-title", crate::i18n::tr(title)),
            Box::new(
                glory::ui::view()
                    .document_part(glory::render::DocumentPart::DescriptionList)
                    .class("card-detail-field-list semantic-card-fields")
                    .fill(fields),
            ),
        ],
    )
}

fn assignee_picker(scope: &Scope, detail: Detail, realm: String) -> View {
    let c = detail.c;
    scope.effect(move || {
        if !c.assignee_picker_open.get() || c.assignee_picker_dirty.get() {
            return;
        }
        let Some(current) = c.selected_card.get() else {
            return;
        };
        // Opening for inspection does not capture an edit basis. An accepted
        // assignment may still be arriving from the preceding save.
        let chosen = card_assigned_actor_ids(&current).into_iter().collect();
        if c.assignee_selected_actor_ids.get_untracked() != chosen {
            c.assignee_selected_actor_ids
                .revise(|value| *value = chosen);
        }
    });
    reactive(c.assignee_picker_open, move |scope, open| {
        if !open {
            return empty();
        }
        if c.selected_card.get_untracked().is_none() {
            return empty();
        }
        let rows = detail
            .app
            .state_store
            .read(|store| card_member_roster(store, &realm));
        let detail_rows = detail.clone();
        let realm = realm.clone();
        let rows = rows.clone();
        let filter_and_card = scope.bond(move || (c.assignee_filter.get(), c.selected_card.get()));
        let body = reactive(filter_and_card, move |scope, (filter, current)| {
            let Some(current) = current else {
                return empty();
            };
            let options = assignment_picker_roster(&rows, &current);
            let labels = detail_rows.app.state_store.read(|store| {
                options
                    .iter()
                    .filter_map(|row| {
                        let label = assignee_label_for_actor(store, &realm, &rows, &row.actor_id);
                        assignee_filter_matches(&filter, &label, &row.actor_id.to_string())
                            .then(|| (row.actor_id.clone(), label))
                    })
                    .collect::<Vec<_>>()
            });
            if labels.is_empty() {
                return paragraph(
                    "assignee-option-empty",
                    crate::i18n::tr("kanban.ui.no_members_match"),
                );
            }
            stack(
                "assignee-options assignee-picker-list",
                labels
                    .into_iter()
                    .map(|(actor, label)| {
                        let selected_actor = actor.clone();
                        let selected = scope.bond(move || {
                            c.assignee_selected_actor_ids
                                .get()
                                .contains(&selected_actor)
                        });
                        let short_id = short_protocol_id(actor.to_string());
                        let avatar =
                            assignee_avatar(scope, detail_rows.app.clone(), &actor, &label);
                        Box::new(
                            sapid::button()
                                .unstyled()
                                .class(scope.bond(move || {
                                    format!(
                                        "secondary assignee-option assignee-picker-option{}",
                                        if selected.get() { " selected" } else { "" }
                                    )
                                }))
                                .name(label.clone())
                                .pressed(selected)
                                .fill(vec![
                                    inline_label(
                                        "assignee-option-check",
                                        scope.bond(move || {
                                            if selected.get() {
                                                "✓".into()
                                            } else {
                                                String::new()
                                            }
                                        }),
                                    ),
                                    avatar,
                                    inline_label("assignee-option-label", label),
                                    inline_label("assignee-option-meta", short_id),
                                ])
                                .on(glory::render::EventKind::Activate, move |_| {
                                    c.assignee_picker_dirty.revise(|dirty| *dirty = true);
                                    c.assignee_selected_actor_ids.revise(|values| {
                                        if !values.insert(actor.clone()) {
                                            values.remove(&actor);
                                        }
                                    })
                                }),
                        ) as View
                    })
                    .collect(),
            )
        });
        let save = detail.clone();
        stack(
            "assignee-popover assignee-picker",
            vec![
                line(
                    "assignee-search",
                    vec![
                        crate::components::ui_icon("search"),
                        Box::new(
                            sapid::text_field()
                                .placeholder(
                                    detail.app.translated(scope, "kanban.ui.filter_members"),
                                )
                                .unstyled()
                                .class("input card-detail-assignee-filter")
                                .name(detail.app.translated(scope, "kanban.ui.filter_members"))
                                .value(c.assignee_filter)
                                .on_value_change(move |value| {
                                    c.assignee_filter.revise(|current| *current = value)
                                }),
                        ),
                    ],
                ),
                body,
                reactive(c.assignee_edit_status, |_scope, status| {
                    if status.trim().is_empty() {
                        empty()
                    } else {
                        paragraph("assignee-edit-status", status)
                    }
                }),
                line(
                    "assignee-popover-actions assignee-picker-actions",
                    vec![
                        action(
                            scope,
                            detail.app.clone(),
                            "card-detail-assignee-clear-draft",
                            "kanban.ui.clear",
                            "secondary",
                            true,
                            move || {
                                c.assignee_picker_dirty.revise(|dirty| *dirty = true);
                                c.assignee_selected_actor_ids.revise(BTreeSet::clear);
                            },
                        ),
                        action(
                            scope,
                            detail.app.clone(),
                            "card-detail-assignee-cancel",
                            "common.cancel",
                            "secondary",
                            true,
                            move || {
                                c.assignee_picker_open.revise(|v| *v = false);
                                c.assignee_filter.revise(String::clear);
                                c.assignee_edit_status.revise(String::clear);
                            },
                        ),
                        action(
                            scope,
                            detail.app.clone(),
                            "card-detail-assignee-save",
                            "common.save",
                            "primary",
                            true,
                            move || save.assignees(),
                        ),
                    ],
                ),
            ],
        )
    })
}
fn due_picker(_scope: &Scope, detail: Detail) -> View {
    let c = detail.c;
    reactive(c.due_picker_open, move |scope, open| {
        if !open {
            return empty();
        }
        let body = detail.clone();
        crate::components::dismissible_popup(
            scope,
            detail.app.clone(),
            crate::components::DismissiblePopupProps {
                overlay_class: "due-date-modal-backdrop".into(),
                surface_class: "due-date-modal".into(),
                aria_label: crate::i18n::tr("kanban.ui.due_date_calendar"),
                on_dismiss: Rc::new(move |()| c.due_picker_open.revise(|value| *value = false)),
                children: Rc::new(move |scope| due_picker_contents(scope, body.clone())),
                overlay_test_id: Some("card-detail-due-editor-backdrop".into()),
                surface_test_id: Some("card-detail-due-editor-dialog".into()),
                overlay_style: None,
                surface_style: None,
            },
        )
    })
}
fn due_picker_contents(scope: &Scope, detail: Detail) -> View {
    let c = detail.c;
    let calendar = due_calendar_widget(
        scope,
        detail.app.locale,
        detail.app.theme_tokens(),
        detail
            .app
            .translated(scope, "kanban.ui.due_date_calendar")
            .into(),
        c.due_edit_value,
        c.due_calendar_month,
    );
    let save = detail.clone();
    let heading = stack(
        "due-date-modal-title",
        vec![
            heading(
                3,
                "",
                detail.app.translated(scope, "kanban.ui.set_due_date"),
            ),
            paragraph(
                "muted",
                detail
                    .app
                    .translated(scope, "kanban.ui.choose_a_date_for_this_card"),
            ),
        ],
    );
    let close = Box::new(
        sapid::button()
            .unstyled()
            .class("secondary due-date-modal-close")
            .name(detail.app.translated(scope, "common.close"))
            .fill(crate::components::ui_icon("x"))
            .on_press(move || c.due_picker_open.revise(|open| *open = false)),
    ) as View;
    let status = reactive(c.due_edit_status, |_, status| {
        if status.trim().is_empty() {
            empty()
        } else {
            paragraph("due-edit-status", status)
        }
    });
    Box::new(glory::prelude::group().fill(vec![
        line("due-date-modal-head", vec![heading, close]),
        stack(
            "due-date-modal-body card-detail-due-picker",
            vec![
                stack(
                    "due-date-modal-field",
                    vec![input(
                        scope,
                        detail.app.clone(),
                        "card-detail-due-value",
                        "kanban.ui.due",
                        c.due_edit_value,
                        true,
                    )],
                ),
                calendar,
                status,
            ],
        ),
        line(
            "due-date-modal-actions",
            vec![
                action(
                    scope,
                    detail.app.clone(),
                    "card-detail-due-today",
                    "Today",
                    "secondary",
                    true,
                    move || {
                        let today = due_calendar_today().strftime("%Y-%m-%d").to_string();
                        c.due_edit_value.revise(|value| *value = today);
                        c.due_calendar_month
                            .revise(|value| *value = default_due_calendar_month());
                    },
                ),
                action(
                    scope,
                    detail.app.clone(),
                    "card-detail-due-clear",
                    "kanban.ui.clear",
                    "secondary due-date-clear-action",
                    true,
                    move || {
                        c.due_edit_value.revise(String::clear);
                        c.due_calendar_month
                            .revise(|value| *value = default_due_calendar_month());
                    },
                ),
                action(
                    scope,
                    detail.app.clone(),
                    "card-detail-due-cancel",
                    "common.cancel",
                    "secondary",
                    true,
                    move || c.due_picker_open.revise(|open| *open = false),
                ),
                action(
                    scope,
                    detail.app.clone(),
                    "card-detail-due-save",
                    "common.save",
                    "primary",
                    {
                        let probe = detail.probe;
                        scope.bond(move || probe.get().gate.is_some())
                    },
                    move || save.due(c.due_edit_value.get_untracked()),
                ),
            ],
        ),
    ]))
}
