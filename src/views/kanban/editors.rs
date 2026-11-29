use glory::Widget;
use glory::ui::markdown::{Command, MarkdownController};

use super::*;

pub(super) fn card_markdown_editor(
    scope: &Scope,
    app: Rc<InksonContext>,
    key: &str,
    label_key: &str,
    value: Cage<String>,
    realm: String,
    allow_image_upload: bool,
) -> View {
    let controller = scope.cage(None::<MarkdownController>);
    let status = scope.cage(String::new());
    let mode = scope.cage(sapid::MarkdownMode::Live);
    let mut editor = sapid::markdown_editor()
        .unstyled()
        .class(format!("card-markdown-editor {key}"))
        .name(app.translated(scope, label_key))
        .placeholder(app.translated(scope, "kanban.editor.placeholder"))
        .value(value)
        .mode(mode)
        .on_mode_change(move |next| mode.revise(|current| *current = next))
        .max_bytes(8192)
        .controller_ref(controller)
        .on_value_change(move |next| value.revise(|current| *current = next));
    for (default, key) in [
        ("Markdown formatting", "kanban.editor.formatting"),
        ("Bold", "kanban.editor.bold"),
        ("Italic", "kanban.editor.italic"),
        ("Strikethrough", "kanban.editor.strikethrough"),
        ("Inline code", "kanban.editor.inline_code"),
        ("Undo", "kanban.editor.undo"),
        ("Redo", "kanban.editor.redo"),
        ("Insert Markdown", "kanban.editor.insert_markdown"),
        ("Insert", "kanban.editor.insert"),
        ("Heading 1", "kanban.editor.heading_1"),
        ("Heading 2", "kanban.editor.heading_2"),
        ("Heading 3", "kanban.editor.heading_3"),
        ("Paragraph", "kanban.editor.paragraph"),
        ("Quote", "kanban.editor.quote"),
        ("Bullet list", "kanban.editor.bullet_list"),
        ("Numbered list", "kanban.editor.numbered_list"),
        ("Task list", "kanban.editor.task_list"),
        ("Table", "kanban.editor.table"),
        ("Code block", "kanban.editor.code_block"),
        ("Horizontal rule", "kanban.editor.horizontal_rule"),
        ("Link", "kanban.editor.link"),
        ("Image", "kanban.editor.image"),
        ("Indent", "kanban.editor.indent"),
        ("Outdent", "kanban.editor.outdent"),
        ("Insert link", "kanban.editor.insert_link"),
        ("Insert image", "kanban.editor.insert_image"),
        ("URL", "kanban.editor.url"),
        (
            "Document changed. Reopen insert.",
            "kanban.editor.source_changed",
        ),
        ("Source", "kanban.editor.source"),
        ("Live preview", "kanban.editor.live"),
        ("Preview", "kanban.editor.preview"),
        ("Cancel", "common.cancel"),
        ("Close", "common.close"),
    ] {
        editor = editor.label(default, app.translated(scope, key));
    }
    let preview_app = app.clone();
    editor = editor.render_preview(move |source| {
        let app = preview_app.clone();
        Box::new(glory::ui::widget(move |scope| {
            let blocks = crate::content::renderer::parse_message_body_with_format(
                &source,
                Some(arkret_sdk::TextFormat::Markdown),
            );
            stack(
                "card-rich-editor-preview",
                vec![crate::content::render_blocks(scope, app.clone(), &blocks)],
            )
            .show_in(scope)
        }))
    });
    if allow_image_upload {
        let weak = scope.downgrade();
        let context = app.clone();
        let available = scope.bond(move || {
            mode.get() != sapid::MarkdownMode::Preview
                && controller
                    .get()
                    .is_some_and(|editor| !editor.composing().get())
        });
        let picker = crate::components::avatar_uploader::image_file_picker_labeled(
            scope,
            app.clone(),
            format!("{key}-image"),
            app.translated(scope, "kanban.editor.upload_image").into(),
            available.into(),
            Rc::new(move |selected| {
                if !available.get_untracked() {
                    return;
                }
                let Some(scope) = weak.upgrade() else {
                    return;
                };
                let owner = scope.downgrade();
                let context = context.clone();
                let realm = realm.clone();
                let generation = context.session_generation.get();
                let account = context.active_account.get();
                status.revise(String::clear);
                let _ = scope.owner().spawn(async move {
                    use base64::Engine as _;
                    let media_hint = selected.media_type.clone();
                    let request = json!({
                        "content_base64": base64::engine::general_purpose::STANDARD.encode(&selected.bytes),
                        "media_type": selected.media_type,
                        "filename": selected.filename,
                    });
                    let result = markdown_editor_upload_via_api(
                        &context.base_url.get_untracked(), context.token.get_untracked(),
                        &realm, true, &request,
                    ).await;
                    if owner.upgrade().is_none() || !context.session_matches(generation, &account) { return; }
                    match result {
                        Ok((blob, media_type)) => {
                            // The authenticated upload supplies the trusted blob reference.
                            let media_type = media_type
                                .filter(|value| value.starts_with("image/"))
                                .unwrap_or(media_hint);
                            if let Some(editor) = controller.get_untracked()
                                && let Err(error) = editor.command(Command::Insert(format!("\n\n![image]({blob}#{media_type})\n\n")))
                            {
                                status.revise(|value| *value = error.to_string());
                            }
                        }
                        Err(error) => status.revise(|value| *value = error),
                    }
                });
            }),
            Rc::new(move |error| status.revise(|value| *value = error)),
        );
        editor = editor.toolbar_extra(picker);
    }
    stack(
        "card-rich-editor",
        vec![
            Box::new(editor),
            paragraph("muted card-rich-editor-status", status),
        ],
    )
}
pub(super) fn edit_actions(
    scope: &Scope,
    app: Rc<InksonContext>,
    status: Cage<String>,
    enabled: impl Into<glory::Vary<bool>>,
    save: impl FnMut() + 'static,
    cancel: impl FnMut() + 'static,
) -> View {
    stack(
        "card-detail-edit-controls",
        vec![
            paragraph("card-detail-edit-status", status),
            line(
                "card-detail-form-actions",
                vec![
                    action(
                        scope,
                        app.clone(),
                        "card-detail-save-button",
                        "common.save",
                        "primary",
                        enabled,
                        save,
                    ),
                    action(
                        scope,
                        app,
                        "card-detail-cancel-edit-button",
                        "common.cancel",
                        "secondary",
                        true,
                        cancel,
                    ),
                ],
            ),
        ],
    )
}
pub(super) fn update_calendar_draft(
    calendar: Cage<CalendarCardFields>,
    update: impl FnOnce(&mut CalendarCardFields),
) {
    calendar.revise(update);
}
fn calendar_text(
    scope: &Scope,
    app: Rc<InksonContext>,
    calendar: Cage<CalendarCardFields>,
    key: &str,
    label: &str,
    get: fn(&CalendarCardFields) -> String,
    set: fn(&mut CalendarCardFields, String),
) -> View {
    let value = scope.cage(get(&calendar.get_untracked()));
    scope.effect(move || {
        let next = get(&calendar.get());
        if next != value.get_untracked() {
            value.revise(|value| *value = next);
        }
    });
    field(scope, app, key, label, value, true, false, move |next| {
        value.revise(|value| *value = next.clone());
        update_calendar_draft(calendar, |calendar| set(calendar, next));
    })
}
pub(super) fn calendar_schedule_edit_form(
    scope: &Scope,
    app: Rc<InksonContext>,
    calendar: Cage<CalendarCardFields>,
    status: Cage<String>,
    enabled: glory::Vary<bool>,
    save: impl FnMut() + 'static,
    cancel: impl FnMut() + 'static,
) -> View {
    macro_rules! edit {
        ($scope:expr, $app:expr, $name:ident, $key:literal, $label:literal) => {
            calendar_text(
                $scope,
                $app,
                calendar,
                $key,
                $label,
                |calendar| calendar.$name.clone(),
                |calendar, next| calendar.$name = next,
            )
        };
    }
    let mut primary = vec![
        edit!(
            scope,
            app.clone(),
            start,
            "card-detail-calendar-start-input",
            "kanban.ui.start"
        ),
        edit!(
            scope,
            app.clone(),
            end,
            "card-detail-calendar-end-input",
            "kanban.ui.end"
        ),
        toggle(
            scope,
            app.clone(),
            "card-detail-calendar-all-day",
            "kanban.ui.all_day",
            scope.bond(move || calendar.get().all_day),
            true,
            move |next| calendar.revise(|calendar| calendar.all_day = next),
        ),
        edit!(
            scope,
            app.clone(),
            timezone,
            "card-detail-calendar-timezone-input",
            "kanban.ui.timezone"
        ),
        calendar_text(
            scope,
            app.clone(),
            calendar,
            "card-detail-calendar-location-input",
            "kanban.ui.location",
            |calendar| calendar.location.clone(),
            |calendar, next| {
                calendar.location = next;
                calendar.location_locked = false;
            },
        ),
    ];
    let frequency = scope.cage(
        if calendar.get_untracked().recurrence_frequency.is_empty() {
            "none".into()
        } else {
            calendar.get_untracked().recurrence_frequency
        },
    );
    scope.effect(move || {
        let next = calendar.get().recurrence_frequency;
        let next = if next.is_empty() {
            "none".to_owned()
        } else {
            next
        };
        if frequency.get_untracked() != next {
            frequency.revise(|value| *value = next);
        }
    });
    primary.push(choice(
        scope,
        app.clone(),
        "card-detail-calendar-recurrence-select",
        "kanban.ui.repeat",
        frequency,
        [
            ("none", "kanban.ui.does_not_repeat"),
            ("daily", "kanban.ui.daily"),
            ("weekly", "kanban.ui.weekly"),
            ("monthly", "kanban.ui.monthly"),
            ("yearly", "kanban.ui.yearly"),
        ]
        .into_iter()
        .map(|(value, label)| (value.into(), crate::i18n::tr(label)))
        .collect(),
        true,
        move |next| {
            frequency.revise(|value| *value = next.clone());
            calendar.revise(|calendar| {
                if next == "none" {
                    calendar.recurrence_frequency.clear();
                    calendar.recurrence_interval.clear();
                    calendar.recurrence_by_day.clear();
                    calendar.recurrence_by_month.clear();
                    calendar.recurrence_by_month_day.clear();
                    calendar.recurrence_by_set_position.clear();
                    calendar.recurrence_first_day_of_week.clear();
                    calendar.recurrence_count.clear();
                    calendar.recurrence_until.clear();
                } else {
                    calendar.recurrence_frequency = next;
                }
            });
        },
    ));
    let recurrence = {
        let app = app.clone();
        reactive(
            scope.bond(move || !calendar.get().recurrence_frequency.is_empty()),
            move |scope, repeat| {
                if !repeat {
                    return empty();
                }
                let open = scope.cage(false);
                let ctx = app.clone();
                stack(
                    "calendar-schedule-disclosure card-detail-calendar-recurrence-options",
                    vec![
                        action(
                            scope,
                            app.clone(),
                            "calendar-recurrence-disclosure",
                            "kanban.ui.customize_recurrence",
                            "calendar-schedule-disclosure-summary",
                            true,
                            move || open.revise(|value| *value = !*value),
                        ),
                        reactive(open, move |scope, open| {
                            if open {
                                stack(
                                    "calendar-schedule-field-grid calendar-schedule-disclosure-body",
                                    vec![
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_interval,
                                            "card-detail-calendar-interval-input",
                                            "kanban.ui.repeat_every"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_by_day,
                                            "card-detail-calendar-by-day-input",
                                            "kanban.ui.days_of_week"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_by_month,
                                            "card-detail-calendar-by-month-input",
                                            "kanban.ui.months"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_by_month_day,
                                            "card-detail-calendar-by-month-day-input",
                                            "kanban.ui.days_of_month"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_by_set_position,
                                            "card-detail-calendar-by-set-position-input",
                                            "kanban.ui.position_in_period"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_first_day_of_week,
                                            "card-detail-calendar-first-weekday-input",
                                            "kanban.ui.week_starts_on"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_count,
                                            "card-detail-calendar-count-input",
                                            "kanban.ui.end_after_occurrences"
                                        ),
                                        edit!(
                                            scope,
                                            ctx.clone(),
                                            recurrence_until,
                                            "card-detail-calendar-until-input",
                                            "kanban.ui.end_on"
                                        ),
                                    ],
                                )
                            } else {
                                empty()
                            }
                        }),
                    ],
                )
            },
        )
    };
    let advanced = scope.cage(false);
    let ctx = app.clone();
    let details = reactive(advanced, move |scope, open| {
        if open {
            let state = scope.cage(if calendar.get_untracked().status.is_empty() {
                "confirmed".into()
            } else {
                calendar.get_untracked().status
            });
            stack(
                "calendar-schedule-field-grid calendar-schedule-disclosure-body",
                vec![
                    choice(
                        scope,
                        ctx.clone(),
                        "card-detail-calendar-status-select",
                        "kanban.ui.calendar_status",
                        state,
                        ["confirmed", "tentative", "cancelled"]
                            .into_iter()
                            .map(|value| {
                                (value.into(), crate::i18n::tr(&format!("kanban.ui.{value}")))
                            })
                            .collect(),
                        true,
                        move |next| {
                            state.revise(|value| *value = next.clone());
                            calendar.revise(|calendar| calendar.status = next);
                        },
                    ),
                    edit!(
                        scope,
                        ctx.clone(),
                        tzdb_version,
                        "card-detail-calendar-tzdb-input",
                        "kanban.ui.tzdb_version"
                    ),
                ],
            )
        } else {
            empty()
        }
    });
    stack(
        "workflow-form card-detail-edit-form calendar-schedule-edit-form card-detail-calendar-edit-form",
        vec![
            stack(
                "calendar-schedule-section calendar-schedule-primary",
                vec![stack("calendar-schedule-field-grid", primary)],
            ),
            recurrence,
            stack(
                "calendar-schedule-disclosure card-detail-calendar-advanced-options",
                vec![
                    action(
                        scope,
                        app.clone(),
                        "calendar-advanced-disclosure",
                        "kanban.ui.advanced_calendar_settings",
                        "calendar-schedule-disclosure-summary",
                        true,
                        move || advanced.revise(|value| *value = !*value),
                    ),
                    details,
                ],
            ),
            edit_actions(scope, app, status, enabled, save, cancel),
        ],
    )
}

#[cfg(test)]
mod tests {
    use glory::render::{Event, NodeId, Props};

    use super::*;

    fn find(app: &glory::ui::App, class: &str) -> NodeId {
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
            {
                return id;
            }
            pending.extend(node.children.iter().copied());
        }
        panic!("missing {class}");
    }

    #[test]
    fn markdown_input_keeps_exact_source_across_modes_locale_and_size_rejection() {
        let directory = tempfile::tempdir().unwrap();
        let app = glory::ui::App::memory();
        let scope = app.scope();
        let context = InksonContext::new(
            scope,
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    directory.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: SharedStateStore::new(LocalStateStore::with_path(
                    directory.path().join("state.json"),
                )),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            Route::Dashboard,
            |_| Box::pin(std::future::pending()),
        );
        context
            .locale
            .revise(|locale| *locale = crate::i18n::UiLocale::En);
        let original =
            "# Title\n\n- [x] task\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n<!-- retain -->";
        let value = scope.cage(original.to_owned());
        app.mount(card_markdown_editor(
            scope,
            context.clone(),
            "test-editor",
            "kanban.ui.description",
            value,
            String::new(),
            false,
        ))
        .unwrap();
        let input = find(&app, "sapid-markdown-source");
        let revision = match app.tree().node(input).unwrap().descriptor.view().props {
            Props::Input(props) => {
                assert_eq!(props.value, original);
                props.revision
            }
            _ => panic!("Markdown must be an editable native multiline input"),
        };
        let draft = format!("{original}\nUnicode: 中文🙂");
        app.dispatch(
            input,
            Event::ValueChanged {
                value: draft.clone(),
                composing: false,
                revision,
            },
        )
        .unwrap();
        assert_eq!(value.get_untracked(), draft);
        app.flush().unwrap();
        let mode = find(&app, "sapid-markdown-mode");
        app.dispatch(mode, Event::Activate).unwrap();
        context
            .locale
            .revise(|locale| *locale = crate::i18n::UiLocale::Zh);
        app.flush().unwrap();
        assert_eq!(find(&app, "sapid-markdown-source"), input);
        assert_eq!(value.get_untracked(), draft);
        assert_eq!(
            app.tree()
                .node(input)
                .unwrap()
                .descriptor
                .view()
                .name
                .as_deref(),
            Some("描述")
        );
        let revision = match app.tree().node(input).unwrap().descriptor.view().props {
            Props::Input(props) => props.revision,
            _ => unreachable!(),
        };
        let _ = app.dispatch(
            input,
            Event::ValueChanged {
                value: "x".repeat(8193),
                composing: false,
                revision,
            },
        );
        app.flush().unwrap();
        assert_eq!(
            value.get_untracked(),
            draft,
            "oversized input cannot publish an invalid card body"
        );
    }
}
