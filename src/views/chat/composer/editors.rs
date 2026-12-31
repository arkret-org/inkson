use super::*;

pub(super) fn edit_draft(
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: &ChatComposerContext,
    value: String,
    editor: interaction::Editor,
) {
    let previous = controller.draft.get_untracked();
    controller
        .mention_picker_state
        .revise(|picker| picker.edit(&previous, &value));
    controller.update_draft(value.clone());
    editor.update_token(controller, context.mentions_enabled, &previous, &value);
    let route = draft_route(controller, context);
    if matches!(
        route,
        arkret_sdk::AgentMentionRoute::Sidecar
            | arkret_sdk::AgentMentionRoute::BlockedMixedPrivateTargets
    ) {
        return;
    }
    if !app
        .state_store
        .read(|store| store.presence_visibility().allows_presence_send())
    {
        return;
    }
    let strand = controller.selected_channel.get_untracked();
    if strand.trim().is_empty() {
        return;
    }
    let Ok(material) = app
        .state_store
        .read(|store| crate::signal::key_material_for_scope(store, &context.selected_realm_id))
    else {
        return;
    };
    let base_url = app.base_url.get_untracked();
    let Some(session_ttl) = app
        .connected_station_description(&base_url)
        .and_then(|description| {
            crate::signal::session_outer_ttl(description.limits.signal_session_max_ttl_ms).ok()
        })
    else {
        return;
    };
    let target = commands::TypingSignalTarget {
        session_ttl,
        base_url,
        realm_id: context.selected_realm_id.clone(),
        strand_id: strand,
        authority: context.authority.clone(),
        device_id: context.device_id.clone(),
        material,
        store: app.state_store.handle(),
    };
    let generation = app.session_generation.get_untracked();
    let account = app.active_account.get_untracked();
    let token = context.token;
    controller.typing_throttle.on_keystroke(move |typing| {
        if app.session_matches(generation, &account) {
            commands::send_typing_signal(target.clone(), token.get_untracked(), typing);
        }
    });
}

pub(super) fn mention_matches(
    controller: ChatController,
    context: &ChatComposerContext,
) -> Vec<crate::messaging::mentions::MentionCandidate> {
    let principal = context.principal_id.as_str();
    let mut candidates = context
        .participants
        .iter()
        .filter(|participant| {
            agent_candidate_is_visible(participant, &context.public_agent_ids, principal)
        })
        .filter_map(|participant| {
            mention_candidate_for_participant(participant, &context.participants, principal)
        })
        .collect::<Vec<_>>();
    candidates.sort_by_key(|candidate| {
        if candidate.subject_account_id.principal_id.as_str() == principal.trim() {
            0u8
        } else if candidate.is_agent
            && candidate
                .controller_subject_account_id
                .as_ref()
                .is_some_and(|account| account.principal_id.as_str() == principal.trim())
        {
            1u8
        } else {
            2u8
        }
    });
    controller
        .mention_picker_state
        .get()
        .filter(&candidates)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>()
}

pub(super) fn mention_picker(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    editor: interaction::Editor,
) -> View {
    use super::super::native::block;
    use crate::presentation::widgets::{empty, paragraph, reactive_distinct};
    let open = scope
        .bond(move || context.get().mentions_enabled && controller.mention_picker_state.get().open);
    reactive_distinct(open, move |scope, open| {
        if !open {
            return empty();
        }
        let matches = scope.bond(move || mention_matches(controller, &context.get()));
        let empty_app = app.clone();
        let suggestions = reactive_distinct(matches, move |scope, matches| {
            if matches.is_empty() {
                return paragraph(
                    "muted",
                    empty_app.translated(scope, "chat.composer.no_matches"),
                );
            }
            block(
                "mention-suggestions",
                matches
                    .into_iter()
                    .map(|candidate| {
                        let label = format!(
                            "@{} — {}",
                            candidate.insert_label(),
                            candidate.subject_account_id
                        );
                        let name = &candidate.display_name;
                        let initial = name
                            .trim_start_matches('@')
                            .chars()
                            .next()
                            .map(|c| c.to_uppercase().to_string())
                            .unwrap_or_default();
                        let mut children: Vec<View> = vec![
                            Box::new(text().class("mention-avatar").content(initial)),
                            Box::new(
                                text()
                                    .class("mention-suggestion-name")
                                    .content(name.clone()),
                            ),
                        ];
                        if candidate.subject_account_id == context.get().authority {
                            children.push(Box::new(
                                text()
                                    .class("mention-self-label")
                                    .content(empty_app.translated(scope, "chat.composer.you")),
                            ));
                        } else if candidate.is_agent {
                            children.push(Box::new(
                                text()
                                    .class(
                                        "badge member-badge-agent mention-suggestion-agent-badge",
                                    )
                                    .content("Agent"),
                            ));
                        }
                        if !name.starts_with("ak:")
                            && candidate.subject_account_id != context.get().authority
                        {
                            let id = &candidate.subject_account_id;
                            let detail = if candidate.insert_label() != name && candidate.is_agent {
                                format!("@{}", candidate.insert_label())
                            } else {
                                short_principal_label(id.principal_id.as_str())
                            };
                            children.push(Box::new(
                                text().class("mention-suggestion-subtitle").content(detail),
                            ));
                        }
                        Box::new(
                            sapid::button()
                                .unstyled()
                                .name(label)
                                .class("secondary mention-suggestion")
                                .fill(group().fill(children))
                                .on(glory::render::EventKind::Activate, move |_| {
                                    editor.select(controller, candidate.clone());
                                }),
                        ) as View
                    })
                    .collect(),
            )
        });
        block(
            "mention-picker",
            vec![
                paragraph(
                    "mention-picker-heading",
                    app.translated(scope, "chat.composer.mention_member"),
                ),
                suggestions,
            ],
        )
    })
}

pub(super) fn poll_composer(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    preview: Bond<Preview>,
) -> View {
    use super::super::native::{block, button, field};
    use crate::presentation::widgets::{empty, line, reactive_distinct};
    let phase = scope.bond(move || {
        (
            preview.get().polls_available,
            controller.poll_draft.get().map(|draft| draft.options.len()),
        )
    });
    reactive_distinct(phase, move |scope, (available, count)| {
        let Some(count) = count.filter(|_| available) else {
            return empty();
        };
        let question = scope.bond(move || {
            controller
                .poll_draft
                .get()
                .map(|draft| draft.question)
                .unwrap_or_default()
        });
        let mut children = vec![field(
            app.translated(scope, "chat.composer.poll_question"),
            "poll-question-input",
            question,
            false,
            move |value| {
                controller.poll_draft.revise(|draft| {
                    if let Some(draft) = draft {
                        draft.set_question(value)
                    }
                })
            },
        )];
        for index in 0..count {
            let value = scope.bond(move || {
                controller
                    .poll_draft
                    .get()
                    .and_then(|draft| draft.options.get(index).cloned())
                    .unwrap_or_default()
            });
            children.push(field(
                app.translated_args(scope, "chat.composer.poll_option", move || {
                    vec![("number", (index + 1).to_string())]
                }),
                "poll-option-input",
                value,
                false,
                move |value| {
                    controller.poll_draft.revise(|draft| {
                        if let Some(draft) = draft {
                            draft.set_option(index, value)
                        }
                    })
                },
            ));
        }
        let send_app = app.clone();
        children.push(line(
            "actions",
            vec![
                button(
                    app.translated(scope, "chat.composer.add_option"),
                    "secondary poll-add-option-button",
                    true,
                    move || {
                        controller.poll_draft.revise(|draft| {
                            if let Some(draft) = draft {
                                draft.add_option()
                            }
                        })
                    },
                ),
                button(
                    app.translated(scope, "chat.composer.send_poll"),
                    "primary send-poll-button",
                    scope.bond(move || {
                        preview.get().plain_enabled
                            && controller
                                .poll_draft
                                .get()
                                .is_some_and(|draft| draft.is_sendable())
                    }),
                    move || {
                        if preview.get_untracked().polls_available
                            && preview.get_untracked().plain_enabled
                        {
                            send::poll(send_app.clone(), controller, context.get_untracked());
                        }
                    },
                ),
                button(
                    app.translated(scope, "common.cancel"),
                    "secondary poll-cancel-button",
                    true,
                    move || controller.poll_draft.revise(|draft| *draft = None),
                ),
            ],
        ));
        block("poll-composer", children)
    })
}
