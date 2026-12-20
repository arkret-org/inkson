use super::*;

pub(super) fn calendar_editor(scope: &Scope, detail: Detail) -> View {
    let c = detail.c;
    crate::presentation::widgets::reactive_distinct(
        scope.bond(move || (c.editing_card_detail.get(), c.card_edit_scope.get())),
        move |scope, (editing, kind)| {
            if editing && kind == CardEditScope::Calendar {
                let body = detail.clone();
                let cancel_popup = detail.clone();
                return crate::components::dismissible_popup(
                    scope,
                    detail.app.clone(),
                    crate::components::DismissiblePopupProps {
                        overlay_class: "due-date-modal-backdrop calendar-schedule-modal-backdrop"
                            .into(),
                        surface_class: "due-date-modal calendar-schedule-modal".into(),
                        aria_label: crate::i18n::tr("kanban.ui.calendar"),
                        on_dismiss: Rc::new(move |()| cancel_popup.cancel()),
                        children: Rc::new(move |scope| {
                            let save = body.clone();
                            let cancel = body.clone();
                            let probe = body.probe;
                            stack("calendar-schedule-modal-content",vec![heading(3,"",body.app.translated(scope,"kanban.ui.edit_schedule")),paragraph("muted",body.app.translated(scope,"kanban.ui.set_the_event_time_recurrence_and_calendar_details")),calendar_schedule_edit_form(scope,body.app.clone(),c.card_edit_calendar,c.card_detail_edit_status,scope.bond(move||probe.get().gate.is_some()).into(),move||save.calendar(),move||cancel.cancel())])
                        }),
                        overlay_test_id: Some("card-detail-calendar-editor-backdrop".into()),
                        surface_test_id: Some("card-detail-calendar-editor-dialog".into()),
                        overlay_style: None,
                        surface_style: None,
                    },
                );
            }
            empty()
        },
    )
}

fn calendar_occurrence_controls(
    scope: &Scope,
    detail: Detail,
    card: KanbanCard,
    item: CalendarAgendaItem,
) -> View {
    let open = scope.cage(false);
    let pending = scope.cage(false);
    let status = scope.cage(String::new());
    let start = scope.cage(item.local_start.clone());
    let end = scope.cage(item.local_end.clone());
    let fields = calendar_event_fields_from_draft(&card.calendar).ok();
    let original_override = fields
        .as_ref()
        .and_then(|fields| fields.occurrence_overrides.as_ref())
        .and_then(|items| {
            items
                .iter()
                .find(|override_| override_.occurrence_key == item.occurrence)
        })
        .cloned();
    let old_location = original_override
        .as_ref()
        .and_then(|item| item.location.clone());
    let display_location = old_location
        .as_ref()
        .or_else(|| fields.as_ref().and_then(|fields| fields.location.as_ref()));
    let location_locked = matches!(
        display_location,
        Some(arkret_sdk::CalendarEventLocation::Encrypted(_))
    );
    let location = scope.cage(match display_location {
        Some(arkret_sdk::CalendarEventLocation::Plaintext(location)) => {
            location.title.clone().unwrap_or_default()
        }
        _ => String::new(),
    });
    let location_changed = scope.cage(false);
    let old_call = original_override.and_then(|item| item.call_id);
    let call = scope.cage(
        old_call
            .as_ref()
            .or_else(|| fields.as_ref().and_then(|fields| fields.call_id.as_ref()))
            .map(ToString::to_string)
            .unwrap_or_default(),
    );
    let call_changed = scope.cage(false);
    let occurrence_key = item.occurrence.clone();
    let display = detail.app.clone();
    let save = Rc::new(
        move |replacement: Option<arkret_sdk::CalendarOccurrenceOverride>| {
            if pending.get_untracked() {
                return;
            }
            let calendar = match calendar_with_occurrence_override(
                &card.calendar,
                &occurrence_key,
                replacement,
            ) {
                Ok(calendar) => calendar,
                Err(error) => {
                    status.revise(|value| *value = error);
                    return;
                }
            };
            let app = detail.app.clone();
            let window = app.clone();
            let context = detail.context.clone();
            let current = card.clone();
            let c = detail.c;
            pending.revise(|value| *value = true);
            spawn_write(window, async move {
                let saved = save_card_calendar_edit(
                    app.clone(),
                    app.base_url.get_untracked(),
                    app.token,
                    context.selected_realm_id,
                    context.principal_id.to_string(),
                    context.device_id.to_string(),
                    current,
                    calendar,
                    context.selected_scope_security_encrypted.get_untracked(),
                    c.editing_card_detail,
                    c.card_detail_actions_open,
                    status,
                    c.selected_card,
                    app.state_store.clone(),
                    c.board_status,
                )
                .await;
                pending.revise(|value| *value = false);
                if saved {
                    open.revise(|value| *value = false);
                }
            });
        },
    );
    let key = item.occurrence.clone();
    reactive(
        scope.bond(move || (open.get(), pending.get(), status.get())),
        move |scope, (expanded, busy, message)| {
            if !expanded {
                return action(
                    scope,
                    display.clone(),
                    "calendar-instance-edit",
                    "kanban.ui.edit_this_occurrence",
                    "secondary",
                    true,
                    move || open.revise(|value| *value = true),
                );
            }
            let update = save.clone();
            let cancel_instance = save.clone();
            let restore = save.clone();
            let key_for_update = key.clone();
            let key_for_cancel = key.clone();
            let retained_location = old_location.clone();
            let retained_call = old_call.clone();
            stack(
                "calendar-instance-editor",
                vec![
                    paragraph(
                        "muted",
                        display.translated(scope, "kanban.ui.only_this_occurrence"),
                    ),
                    field(
                        scope,
                        display.clone(),
                        "calendar-instance-start",
                        "kanban.ui.start",
                        start,
                        !busy,
                        false,
                        move |next| start.revise(|value| *value = next),
                    ),
                    field(
                        scope,
                        display.clone(),
                        "calendar-instance-end",
                        "kanban.ui.end",
                        end,
                        !busy,
                        false,
                        move |next| end.revise(|value| *value = next),
                    ),
                    field(
                        scope,
                        display.clone(),
                        "calendar-instance-location",
                        "kanban.ui.location",
                        location,
                        !busy && !location_locked,
                        false,
                        move |next| {
                            location.revise(|value| *value = next);
                            location_changed.revise(|value| *value = true);
                        },
                    ),
                    field(
                        scope,
                        display.clone(),
                        "calendar-instance-call",
                        "kanban.ui.call_id",
                        call,
                        !busy,
                        false,
                        move |next| {
                            call.revise(|value| *value = next);
                            call_changed.revise(|value| *value = true);
                        },
                    ),
                    paragraph("error", message),
                    line(
                        "actions",
                        vec![
                            action(
                                scope,
                                display.clone(),
                                "calendar-instance-save",
                                "kanban.ui.reschedule_this_occurrence",
                                "primary",
                                !busy,
                                move || {
                                    let call_id = if call_changed.get_untracked() {
                                        let value = call.get_untracked();
                                        if value.trim().is_empty() {
                                            None
                                        } else {
                                            match arkret_sdk::CallId::new(value.trim()) {
                                                Ok(value) => Some(value),
                                                Err(error) => {
                                                    status
                                                        .revise(|value| *value = error.to_string());
                                                    return;
                                                }
                                            }
                                        }
                                    } else {
                                        retained_call.clone()
                                    };
                                    let location = if location_changed.get_untracked() {
                                        let value = location.get_untracked();
                                        (!value.trim().is_empty()).then(|| {
                                            arkret_sdk::CalendarEventLocation::Plaintext(
                                                arkret_sdk::CalendarLocation {
                                                    title: Some(value.trim().to_owned()),
                                                    address: None,
                                                    geo_uri: None,
                                                    uri: None,
                                                },
                                            )
                                        })
                                    } else {
                                        retained_location.clone()
                                    };
                                    update(Some(arkret_sdk::CalendarOccurrenceOverride { occurrence_key: key_for_update.clone(), status: arkret_sdk::CalendarOccurrenceOverrideStatus::Rescheduled, start: Some(start.get_untracked()), end: Some(end.get_untracked()), location, call_id }));
                                },
                            ),
                            action(
                                scope,
                                display.clone(),
                                "calendar-instance-cancel",
                                "kanban.ui.cancel_this_occurrence",
                                "danger",
                                !busy,
                                move || {
                                    cancel_instance(Some(arkret_sdk::CalendarOccurrenceOverride {
                                        occurrence_key: key_for_cancel.clone(),
                                        status:
                                            arkret_sdk::CalendarOccurrenceOverrideStatus::Cancelled,
                                        start: None,
                                        end: None,
                                        location: None,
                                        call_id: None,
                                    }))
                                },
                            ),
                            action(
                                scope,
                                display.clone(),
                                "calendar-instance-restore",
                                "kanban.ui.restore_series_occurrence",
                                "secondary",
                                !busy,
                                move || restore(None),
                            ),
                            action(
                                scope,
                                display.clone(),
                                "calendar-instance-close",
                                "common.cancel",
                                "secondary",
                                !busy,
                                move || open.revise(|value| *value = false),
                            ),
                        ],
                    ),
                ],
            )
        },
    )
}

pub(super) fn calendar_view(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let c = detail.c;
    reactive(
        scope.bond(move || (c.editing_card_detail.get(), c.card_edit_scope.get())),
        move |scope, (editing, kind)| {
            if editing && kind == CardEditScope::Calendar {
                return empty();
            }
            let schedule = &card.calendar;
            let mut children = vec![];
            if schedule.has_schedule() {
                let mut fields = vec![];
                for (label, value) in [
                    ("kanban.ui.start", schedule.start.clone()),
                    ("kanban.ui.end", schedule.end.clone()),
                    ("kanban.ui.timezone", schedule.timezone.clone()),
                    ("kanban.ui.status", schedule.status.clone()),
                    ("kanban.ui.recurrence", schedule.recurrence_label()),
                    (
                        "kanban.ui.location",
                        if schedule.location_locked {
                            MLS_LOCKED_FIELD_PLACEHOLDER.into()
                        } else {
                            schedule.location.clone()
                        },
                    ),
                ] {
                    if !value.is_empty() {
                        fields.push(line(
                            "calendar-summary-row",
                            vec![
                                paragraph("calendar-summary-label", crate::i18n::tr(label)),
                                paragraph("calendar-summary-value", value),
                            ],
                        ));
                    }
                }
                if schedule.all_day {
                    fields.push(paragraph(
                        "calendar-summary-mode",
                        crate::i18n::tr("kanban.ui.all_day"),
                    ));
                }
                children.push(stack("calendar-summary", fields));
                children.push(
                    match calendar_display_agenda(
                        schedule,
                        &card.calendar_schedule_basis_refs,
                        arkret_canonical::Timestamp::now(),
                    ) {
                        Ok(items) if !items.is_empty() => stack(
                            "calendar-agenda card-detail-calendar-agenda",
                            items
                                .into_iter()
                                .map(|item| {
                                    line(
                                        "calendar-agenda-item",
                                        vec![
                                            paragraph(
                                                "calendar-agenda-start",
                                                item.local_start.clone(),
                                            ),
                                            paragraph(
                                                "calendar-agenda-end",
                                                item.local_end.clone(),
                                            ),
                                            paragraph(
                                                "calendar-agenda-location",
                                                item.location.clone().unwrap_or_default(),
                                            ),
                                            paragraph(
                                                "calendar-agenda-call",
                                                item.call_id
                                                    .as_ref()
                                                    .map(ToString::to_string)
                                                    .unwrap_or_default(),
                                            ),
                                            paragraph(
                                                "calendar-agenda-status",
                                                if item.cancelled {
                                                    crate::i18n::tr("kanban.ui.cancelled")
                                                } else {
                                                    String::new()
                                                },
                                            ),
                                            calendar_occurrence_controls(
                                                scope,
                                                detail.clone(),
                                                card.clone(),
                                                item,
                                            ),
                                        ],
                                    )
                                })
                                .collect(),
                        ),
                        Ok(_) => paragraph(
                            "card-detail-calendar-agenda-empty",
                            crate::i18n::tr("kanban.ui.no_occurrences_in_the_next_90_days"),
                        ),
                        Err(error) => paragraph("card-detail-calendar-agenda-unresolved", error),
                    },
                );
                children.push(rsvp_view(scope, detail.clone(), card.clone()));
            }
            let edit = detail.clone();
            let enabled = card_detail_edit_ready(&card);
            children.push(action(
                scope,
                detail.app.clone(),
                "card-detail-calendar-edit",
                if schedule.has_schedule() {
                    "kanban.ui.edit_schedule"
                } else {
                    "kanban.ui.add_schedule"
                },
                "secondary",
                enabled,
                move || {
                    edit.begin(CardEditScope::Calendar, None);
                    c.calendar_rsvp_occurrence.revise(|v| {
                        *v = calendar_occurrence_hint(&c.card_edit_calendar.get_untracked())
                    });
                },
            ));
            stack("calendar-editor card-detail-calendar", children)
        },
    )
}
fn rsvp_view(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let c = detail.c;
    let status = card.calendar_rsvp.clone();
    let mut children = vec![];
    if status.has_any() {
        if let Some(own) = status.own_status {
            children.push(paragraph("calendar-rsvp-own card-detail-rsvp-own", own));
        }
        if status.own_needs_reconfirmation {
            children.push(paragraph(
                "calendar-rsvp-reconfirm card-detail-rsvp-reconfirm",
                "Schedule changed. Please confirm your response again.",
            ));
        }
        children.push(paragraph(
            "calendar-rsvp-counts card-detail-rsvp-counts",
            format!(
                "{} yes · {} maybe · {} no",
                status.accepted, status.tentative, status.declined
            ),
        ));
        if status.excluded > 0 {
            children.push(paragraph(
                "calendar-rsvp-excluded card-detail-rsvp-excluded",
                format!("{} response(s) no longer count", status.excluded),
            ));
        }
    }
    children.push(input(
        scope,
        detail.app.clone(),
        "card-detail-calendar-rsvp-occurrence",
        "Occurrence",
        c.calendar_rsvp_occurrence,
        true,
    ));
    let mut buttons = vec![action(
        scope,
        detail.app.clone(),
        "card-detail-rsvp-series",
        "Entire series",
        "secondary",
        true,
        move || c.calendar_rsvp_occurrence.revise(String::clear),
    )];
    for (status, label) in [
        ("accepted", "Yes"),
        ("tentative", "Maybe"),
        ("declined", "No"),
    ] {
        let detail = detail.clone();
        let card = card.clone();
        buttons.push(Box::new(
            sapid::button()
                .unstyled()
                .class(format!("btn secondary card-detail-rsvp-{status}"))
                .label(label)
                .enabled(card.state == CardState::Synced)
                .on_press(move || {
                    dispatch_calendar_rsvp(
                        detail.app.clone(),
                        detail.app.base_url.get_untracked(),
                        detail.app.token,
                        detail.context.selected_realm_id.clone(),
                        detail.context.principal_id.to_string(),
                        card.clone(),
                        status,
                        c.calendar_rsvp_occurrence.get_untracked(),
                        detail.app.state_store.clone(),
                        c.board_status,
                    )
                }),
        ) as View);
    }
    children.push(line("calendar-rsvp-actions", buttons));
    stack("calendar-rsvp card-detail-calendar-rsvp", children)
}
