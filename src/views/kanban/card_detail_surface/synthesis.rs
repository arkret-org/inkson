use super::*;

fn track_editor(scope: &Scope, detail: Detail, synthesis: bool) -> View {
    let c = detail.c;
    let save = detail.clone();
    let cancel = detail.clone();
    let value = if synthesis {
        c.card_edit_synthesis
    } else {
        c.card_edit_body
    };
    let allow_image = detail
        .context
        .selected_scope_security_encrypted
        .get_untracked()
        == Some(false);
    let ready = detail.save_ready(scope);
    stack(
        "workflow-form card-detail-edit-form",
        vec![
            card_markdown_editor(
                scope,
                detail.app.clone(),
                if synthesis {
                    "card-detail-synthesis-input"
                } else {
                    "card-detail-description-input"
                },
                if synthesis {
                    "kanban.ui.synthesis"
                } else {
                    "kanban.ui.description"
                },
                value,
                detail.context.selected_realm_id.clone(),
                allow_image,
            ),
            paragraph("muted", {
                let probe = detail.probe;
                scope.bond(move || {
                    let probe = probe.get();
                    probe.blocked_reason.unwrap_or_else(|| {
                        if probe.checking {
                            "Checking sync and encryption readiness...".into()
                        } else {
                            String::new()
                        }
                    })
                })
            }),
            edit_actions(
                scope,
                detail.app.clone(),
                c.card_detail_edit_status,
                ready,
                move || save.save(),
                move || cancel.cancel(),
            ),
        ],
    )
}
fn synthesis_revision(
    entry: &CardSynthesisTrackEntry,
    selected: Option<&str>,
) -> (CardSynthesisRevision, bool, usize) {
    let latest = entry
        .revisions
        .last()
        .cloned()
        .unwrap_or_else(|| CardSynthesisRevision {
            id: entry.id.clone(),
            body: entry.body.clone(),
            actor_id: entry.actor_id.clone(),
            author_label: entry.author_label.clone(),
            timestamp_label: entry.timestamp_label.clone(),
            sort_key: entry.sort_key.clone(),
        });
    let revision = selected
        .and_then(|id| entry.revisions.iter().find(|revision| revision.id == id))
        .cloned()
        .unwrap_or_else(|| latest.clone());
    let version = entry
        .revisions
        .iter()
        .position(|candidate| candidate.id == revision.id)
        .unwrap_or(entry.revisions.len().saturating_sub(1))
        + 1;
    let is_latest = revision.id == latest.id;
    (revision, is_latest, version)
}

fn synthesis_entry(
    scope: &Scope,
    detail: Detail,
    entry: CardSynthesisTrackEntry,
    editing: bool,
    can_edit: bool,
) -> View {
    let c = detail.c;
    let show_history = c.card_synthesis_history_open_id;
    let show_edit = !c.editing_card_detail.get_untracked();
    let selected_history = c.card_synthesis_selected_revision_id;
    let selected_entry = entry.clone();
    let displayed =
        scope.bond(move || synthesis_revision(&selected_entry, selected_history.get().as_deref()));
    let principal = detail.context.principal_id.to_string();
    let class = scope.bond(move || {
        let (revision, latest, _) = displayed.get();
        format!(
            "card-synthesis-entry {}{}",
            if latest { "is-latest" } else { "is-history" },
            if actor_is_current_account(&revision.actor_id, &principal) {
                " is-own"
            } else {
                ""
            }
        )
    });
    let header_detail = detail.clone();
    let header_entry = entry.clone();
    let header = crate::presentation::widgets::reactive_distinct(
        displayed,
        move |scope, (revision, latest, version)| {
            let own = actor_is_current_account(
                &revision.actor_id,
                header_detail.context.principal_id.as_str(),
            );
            let author = crate::components::actor_identity_label(
                scope,
                header_detail.app.clone(),
                crate::components::ActorIdentityLabelProps {
                    label: revision.author_label,
                    title: Some(if revision.actor_id.trim().is_empty() {
                        crate::i18n::tr("kanban.ui.unknown_author")
                    } else {
                        revision.actor_id
                    }),
                    class: Some("card-synthesis-author".into()),
                    test_id: Some("card-synthesis-author".into()),
                    self_badge_test_id: Some("card-synthesis-self-badge".into()),
                    is_self: own,
                    ..Default::default()
                },
            );
            let mut head = vec![
                author,
                Box::new(
                    glory::ui::text()
                        .content(revision.timestamp_label)
                        .class("card-synthesis-time"),
                ) as View,
                Box::new(
                    glory::ui::text()
                        .content(format!("v{version}"))
                        .class("badge"),
                ),
            ];
            head.push(Box::new(
                glory::ui::text()
                    .content(if latest {
                        "latest".into()
                    } else {
                        crate::i18n::tr("kanban.ui.historical_version")
                    })
                    .class(if latest {
                        "badge badge-success"
                    } else {
                        "badge badge-warning"
                    }),
            ));
            if !latest {
                head.push(action(
                    scope,
                    header_detail.app.clone(),
                    "card-synthesis-latest-button",
                    "kanban.ui.latest",
                    "secondary badge card-synthesis-latest-button",
                    true,
                    move || {
                        selected_history.revise(|value| *value = None);
                        show_history.revise(|value| *value = None);
                    },
                ));
            }
            if header_entry.revisions.len() > 1 {
                let entry_id = header_entry.id.clone();
                let trigger = Box::new(
                    sapid::button()
                        .unstyled()
                        .class("secondary badge card-synthesis-history-trigger")
                        .label("edited")
                        .on_press(move || {
                            show_history.revise(|open| {
                                *open = if open.as_deref() == Some(entry_id.as_str()) {
                                    None
                                } else {
                                    Some(entry_id.clone())
                                }
                            })
                        }),
                ) as View;
                let revisions = header_entry.clone();
                let history_app = header_detail.app.clone();
                let principal = header_detail.context.principal_id.to_string();
                let menu = reactive(show_history, move |scope, open| {
                    if open.as_deref() != Some(revisions.id.as_str()) {
                        return empty();
                    }
                    let selected =
                        synthesis_revision(&revisions, selected_history.get_untracked().as_deref())
                            .0
                            .id;
                    let latest = revisions
                        .revisions
                        .last()
                        .map(|revision| revision.id.as_str());
                    let mut items = vec![paragraph(
                        "card-synthesis-history-title",
                        crate::i18n::tr("kanban.ui.history"),
                    )];
                    for (index, revision) in revisions.revisions.iter().enumerate().rev() {
                        let id = revision.id.clone();
                        let is_latest = Some(id.as_str()) == latest;
                        let summary = card_summary_text(&revision.body);
                        let preview = if summary.chars().count() > 72 {
                            format!("{}...", summary.chars().take(72).collect::<String>())
                        } else {
                            summary
                        };
                        let mut content = vec![inline_label("badge", format!("v{}", index + 1))];
                        if is_latest {
                            content.push(inline_label(
                                "badge badge-success card-synthesis-history-latest",
                                "latest",
                            ));
                        }
                        content.push(inline_label(
                            "card-synthesis-history-author",
                            revision.author_label.clone(),
                        ));
                        if actor_is_current_account(&revision.actor_id, &principal) {
                            content.push(crate::components::self_attribution_badge_inline(
                                scope,
                                history_app.clone(),
                                crate::components::SelfAttributionBadgeProps {
                                    class: Some("card-synthesis-history-self-badge".into()),
                                    test_id: Some("card-synthesis-history-self-badge".into()),
                                },
                            ));
                        }
                        content.push(inline_label(
                            "card-synthesis-history-time",
                            revision.timestamp_label.clone(),
                        ));
                        content.push(inline_label("card-synthesis-history-preview", preview));
                        items.push(Box::new(
                            sapid::button()
                                .unstyled()
                                .class(if id == selected {
                                    "secondary card-synthesis-history-item active"
                                } else {
                                    "secondary card-synthesis-history-item"
                                })
                                .name(format!(
                                    "v{} {} {}",
                                    index + 1,
                                    revision.author_label,
                                    revision.timestamp_label
                                ))
                                .fill(content)
                                .on_press(move || {
                                    selected_history
                                        .revise(|value| *value = (!is_latest).then(|| id.clone()));
                                    show_history.revise(|value| *value = None);
                                }),
                        ));
                    }
                    stack("card-synthesis-history-menu", items)
                });
                head.push(stack("card-synthesis-history-wrap", vec![trigger, menu]));
            }
            if show_edit {
                let edit = header_detail.clone();
                let target = header_entry.clone();
                head.push(action(
                    scope,
                    header_detail.app.clone(),
                    "card-detail-edit-synthesis-button",
                    "common.edit",
                    "secondary card-detail-mini-action card-synthesis-entry-edit",
                    can_edit,
                    move || edit.begin(CardEditScope::Synthesis, Some(target.clone())),
                ));
            }
            line("card-synthesis-entry-head", head)
        },
    );
    let body = if editing {
        track_editor(scope, detail, true)
    } else {
        let app = detail.app;
        crate::presentation::widgets::reactive_distinct(displayed, move |scope, (revision, ..)| {
            render_body(scope, app.clone(), &revision.body)
        })
    };
    Box::new(glory::ui::view().class(class).fill(vec![header, body]))
}

pub(super) fn narrative(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let c = detail.c;
    let displayed = detail.card;
    let source = scope.bond(move || {
        (
            c.card_detail_tab.get(),
            c.editing_card_detail.get(),
            c.card_edit_scope.get(),
            if c.editing_card_detail.get()
                && matches!(
                    c.card_edit_scope.get(),
                    CardEditScope::Description | CardEditScope::Synthesis
                )
            {
                None
            } else {
                displayed.get()
            },
        )
    });
    crate::presentation::widgets::reactive_distinct(
        source,
        move |scope, (tab, editing, kind, current)| {
            let card = current.unwrap_or_else(|| card.clone());
            match tab {
                CardDetailContentTab::Discussion => empty(),
                CardDetailContentTab::Description => {
                    if editing && kind == CardEditScope::Description {
                        return track_editor(scope, detail.clone(), false);
                    }
                    let mut children = vec![];
                    if card.description_locked {
                        children.push(paragraph(
                            "card-detail-empty card-detail-description-locked",
                            MLS_LOCKED_FIELD_PLACEHOLDER,
                        ));
                    } else {
                        if !card.description_body.trim().is_empty() {
                            children.push(stack(
                                "card-detail-description card-description-body",
                                vec![render_body(
                                    scope,
                                    detail.app.clone(),
                                    &card.description_body,
                                )],
                            ));
                        }
                        let edit = detail.clone();
                        children.push(line(
                            "card-synthesis-footer-action",
                            vec![action(
                                scope,
                                detail.app.clone(),
                                "card-detail-edit-description-button",
                                if card.description_body.trim().is_empty() {
                                    "kanban.ui.add_description"
                                } else {
                                    "kanban.ui.edit_description"
                                },
                                "secondary card-detail-mini-action",
                                card_detail_edit_ready(&card),
                                move || edit.begin(CardEditScope::Description, None),
                            )],
                        ));
                    }
                    stack(
                        "card-detail-tab-panel card-detail-synthesis-panel card-description-panel",
                        children,
                    )
                }
                CardDetailContentTab::Synthesis => {
                    if card.synthesis_locked {
                        return paragraph(
                            "card-detail-empty card-detail-synthesis-locked",
                            MLS_LOCKED_FIELD_PLACEHOLDER,
                        );
                    }
                    let detail = detail.clone();
                    let can_edit = card_detail_edit_ready(&card);
                    crate::presentation::widgets::reactive_distinct(
                        detail.context.synthesis_entries,
                        move |scope, entries| {
                            let mut children = vec![];
                            if entries.is_empty() {
                                children.push(paragraph(
                                    "card-detail-empty",
                                    detail.app.translated(scope, "kanban.ui.no_synthesis_yet"),
                                ));
                            }
                            for entry in entries {
                                let editing_this = editing
                                    && kind == CardEditScope::Synthesis
                                    && c.card_edit_synthesis_target_id.get_untracked().as_deref()
                                        == Some(entry.id.as_str());
                                children.push(synthesis_entry(
                                    scope,
                                    detail.clone(),
                                    entry,
                                    editing_this,
                                    can_edit,
                                ));
                            }
                            if editing
                                && kind == CardEditScope::Synthesis
                                && c.card_edit_synthesis_target_id.get_untracked().is_none()
                            {
                                children.push(track_editor(scope, detail.clone(), true));
                            } else {
                                let new = detail.clone();
                                children.push(line(
                                    "card-synthesis-footer-action",
                                    vec![action(
                                        scope,
                                        detail.app.clone(),
                                        "card-detail-new-synthesis-button",
                                        "kanban.ui.new",
                                        "secondary card-detail-mini-action",
                                        can_edit,
                                        move || new.begin(CardEditScope::Synthesis, None),
                                    )],
                                ));
                            }
                            stack(
                                "card-detail-tab-panel card-synthesis-panel",
                                vec![stack("card-synthesis-track", children)],
                            )
                        },
                    )
                }
            }
        },
    )
}
