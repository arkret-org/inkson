use arkret_wire::event_kind_str;

use super::*;

mod access;
mod commands;
mod deferred_plaintext;
mod files;
mod interaction;
#[cfg(not(target_arch = "wasm32"))]
mod native_selection;
mod send;

fn primary_send_action(
    scope: &Scope,
    label: impl Into<Vary<String>>,
    enabled: impl Into<Vary<bool>>,
    busy: impl Into<Vary<bool>>,
    checking: impl Into<Vary<bool>>,
    send: impl FnMut() + 'static,
) -> View {
    let busy = busy.into();
    let checking = checking.into();
    Box::new(
        sapid::button()
            .unstyled()
            .label(label)
            .enabled(enabled)
            .class(scope.bond({
                let checking = checking.clone();
                move || {
                    if checking.get() {
                        "primary send-chat-button send-readiness-checking".to_owned()
                    } else {
                        "primary send-chat-button".to_owned()
                    }
                }
            }))
            .loading(busy)
            .on_press(send),
    )
}

#[cfg(test)]
mod tests;

fn composer_audience_hint(
    app: Rc<crate::presentation::InksonContext>,
    route: Bond<arkret_sdk::AgentMentionRoute>,
) -> View {
    crate::presentation::widgets::reactive_distinct(route, move |scope, route| {
        let key = match route {
            arkret_sdk::AgentMentionRoute::Shared => "chat.composer.realm_scope",
            arkret_sdk::AgentMentionRoute::Direct => "chat.composer.direct_scope",
            arkret_sdk::AgentMentionRoute::Sidecar => "chat.composer.private_scope",
            arkret_sdk::AgentMentionRoute::BlockedMixedPrivateTargets => {
                "chat.composer.mixed_targets"
            }
        };
        crate::presentation::widgets::paragraph("composer-send-scope", app.translated(scope, key))
    })
}

fn ordinary_composer_scope(realm: &str, channel: &ChannelEntity) -> Option<arkret_sdk::ScopeRef> {
    if channel.is_private_sidecar {
        return None;
    }
    let realm_id = arkret_sdk::RealmId::new(realm.to_owned()).ok()?;
    Some(arkret_sdk::ScopeRef::Realm { realm_id })
}

#[derive(Clone)]
pub(super) struct ChatComposerContext {
    pub sidecar_route_pending: Cage<bool>,
    pub selected_channel_info: Option<ChannelEntity>,
    pub authority: arkret_sdk::AccountId,
    pub did: arkret_sdk::Did,
    pub principal_id: arkret_sdk::DidCoreId,
    pub account_display_label: String,
    pub participants: Vec<SpaceParticipant>,
    pub selected_realm_id: String,
    pub device_id: arkret_sdk::DeviceId,
    pub selected_channel_security_encrypted: bool,
    pub selected_realm_pending_mls_binding: bool,
    pub selected_realm_pending_mls_binding_reason: Option<String>,
    pub send_readiness_checking: bool,
    pub active_sidecar_session: Option<crate::sidecar::HostedSidecarState>,
    pub sidecar_send_block_reason: Option<String>,
    pub public_agent_ids: std::collections::BTreeSet<String>,
    pub interaction_modes:
        std::collections::BTreeMap<arkret_sdk::AccountId, arkret_sdk::AgentInteractionMode>,
    pub mention_insert_request: Option<Cage<Option<MentionInsertRequest>>>,
    pub mentions_enabled: bool,
    pub token: Cage<String>,
    pub frontier_state: Cage<String>,
}

pub(super) fn chat_mentions_enabled(direct_mode: bool) -> bool {
    !direct_mode
}

pub(super) fn active_composer_mention_token(
    mentions_enabled: bool,
    value: &str,
) -> Option<(String, usize, usize)> {
    mentions_enabled
        .then(|| crate::messaging::mentions::active_mention_token_at_end(value))
        .flatten()
}

/// Match desktop chat conventions while leaving Shift+Enter to the textarea.
/// Ctrl/Cmd+Enter remain send aliases because those modifiers are not blockers.
#[cfg(test)]
pub(super) fn chat_composer_should_send_key(
    key: &str,
    shift: bool,
    alt: bool,
    is_composing: bool,
    is_auto_repeating: bool,
) -> bool {
    key == "Enter" && !shift && !alt && !is_composing && !is_auto_repeating
}

#[cfg(test)]
pub(super) fn chat_secure_send_blocked(
    pending_mls_binding: bool,
    creator_mls_bootstrap_pending: bool,
    sidecar_send_blocked: bool,
    sidecar_route_pending: bool,
) -> bool {
    pending_mls_binding
        || creator_mls_bootstrap_pending
        || sidecar_send_blocked
        || sidecar_route_pending
}

fn latest_source_event_anchor(
    messages: &[ChatMessage],
    realm_id: &str,
    strand_id: &str,
) -> Option<String> {
    messages
        .iter()
        .rev()
        .find(|message| {
            message.realm_id == realm_id
                && message.strand_id == strand_id
                && !message.pending
                && !message.failed
                && message.protocol_content.as_ref().is_some_and(|content| {
                    content.source.as_str() == message.id
                        && matches!(
                            &content.scope,
                            arkret_sdk::ScopeRef::Realm { realm_id: source }
                                if source.as_str() == realm_id
                        )
                })
                && arkret_sdk::EventId::new(message.id.clone()).is_ok()
        })
        .map(|message| message.id.clone())
}

pub(super) fn sidecar_request_targets(
    mentions_enabled: bool,
    mentions: &[MentionNode],
    participants: &[SpaceParticipant],
    principal_id: &str,
) -> Vec<String> {
    owned_agent_ids_from_composer(mentions_enabled, mentions, participants, principal_id)
}

fn sidecar_session_for_draft(
    route: arkret_sdk::AgentMentionRoute,
    session: Option<&crate::sidecar::HostedSidecarState>,
) -> Option<&crate::sidecar::HostedSidecarState> {
    session.filter(|_| route == arkret_sdk::AgentMentionRoute::Sidecar)
}

fn draft_scope_send_blocked(
    route: arkret_sdk::AgentMentionRoute,
    original_blocked: bool,
    private_blocked: bool,
) -> bool {
    match route {
        arkret_sdk::AgentMentionRoute::Sidecar => private_blocked,
        arkret_sdk::AgentMentionRoute::BlockedMixedPrivateTargets => true,
        arkret_sdk::AgentMentionRoute::Shared | arkret_sdk::AgentMentionRoute::Direct => {
            original_blocked
        }
    }
}

fn installed_sidecar_send_blocked(
    private_draft: bool,
    session_installed: bool,
    access_blocked: bool,
    gate: Option<&crate::mls::send_gate::MlsSendGate>,
) -> bool {
    private_draft
        && session_installed
        && (access_blocked
            || !matches!(gate, Some(crate::mls::send_gate::MlsSendGate::Encrypted(_))))
}

#[derive(Clone, PartialEq)]
struct Preview {
    route: arkret_sdk::AgentMentionRoute,
    upload_scope: Option<arkret_sdk::ScopeRef>,
    plaintext: bool,
    plain_enabled: bool,
    secure_enabled: bool,
    polls_available: bool,
    polls_enabled: bool,
    schedule_available: bool,
    pending: bool,
    title: String,
}

fn draft_route(
    controller: ChatController,
    context: &ChatComposerContext,
) -> arkret_sdk::AgentMentionRoute {
    let scope = if !context.mentions_enabled {
        arkret_sdk::AgentMentionComposerScope::Direct
    } else {
        arkret_sdk::AgentMentionComposerScope::Realm
    };
    let text = controller.draft.get();
    let candidates = controller
        .mention_picker_state
        .get()
        .bound_candidates(&text);
    let mentions = composer_mention_nodes(
        context.mentions_enabled,
        &text,
        &candidates,
        context.principal_id.as_str(),
    );
    composer_agent_mode_route(
        scope,
        &mentions,
        &context.participants,
        &context.authority,
        &candidates,
        &context.interaction_modes,
    )
}

#[cfg(target_arch = "wasm32")]
fn attachment_file_control(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    preview: Bond<Preview>,
    available: Cage<bool>,
    menu: bool,
) -> View {
    let label = if menu {
        "chat.composer.add_attachment"
    } else {
        "chat.composer.drop_attachment"
    };
    let file_control = scope.cage(None::<sapid::FileController>);
    let selected_leases = scope.cage(0usize);
    let owner = scope.downgrade();
    let upload_app = app.clone();
    Box::new(
        sapid::file_button()
            .unstyled()
            .label(app.translated(scope, label))
            .class(if menu {
                "secondary attachment-menu-item attachment-file-picker"
            } else {
                "secondary compose-drop-zone"
            })
            .name(app.translated(scope, label))
            .configuration(glory::render::FileConfig {
                multiple: true,
                drop: true,
                max_files: 32,
                max_file_bytes: 64 * 1024 * 1024,
                max_total_bytes: 64 * 1024 * 1024,
                ..Default::default()
            })
            .controller_ref(file_control)
            .enabled(scope.bond(move || {
                (!menu || controller.attachment_menu_open.get())
                    && preview.get().upload_scope.is_some()
                    || selected_leases.get() > 0
            }))
            .on_files(move |selected| {
                let Some(owner) = owner.upgrade() else { return };
                let Some(control) = file_control.get_untracked() else {
                    return;
                };
                let files = selected
                    .into_iter()
                    .map(|file| {
                        files::AttachmentFile::selected(
                            &owner,
                            control.clone(),
                            file,
                            selected_leases,
                            available,
                        )
                    })
                    .collect();
                controller
                    .attachment_menu_open
                    .revise(|value| *value = false);
                commands::upload_dropped_attachments(
                    owner.downgrade(),
                    controller,
                    upload_app.base_url.get_untracked(),
                    context.get_untracked().token.get_untracked(),
                    preview.get_untracked().upload_scope,
                    commands::AttachmentUpload::Files(files),
                );
            }),
    )
}

struct ComposerInputProps {
    #[cfg(not(target_arch = "wasm32"))]
    composing: Cage<bool>,
    selected_channel: Cage<String>,
    bound_channel: String,
    draft: Cage<String>,
    storage_status: Vary<&'static str>,
    available: Cage<bool>,
    node_ref: Cage<Option<glory::render::NodeId>>,
}

pub(super) fn chat_composer(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    probe: Bond<crate::views::secure_send::ScopeSendProbe>,
    available: Cage<bool>,
) -> View {
    use super::native::{block, button};
    use crate::presentation::widgets::{empty, line, paragraph, plain, reactive_distinct};
    let private_scope = scope.bond(move || {
        let context = context.get();
        let route = draft_route(controller, &context);
        sidecar_session_for_draft(route, context.active_sidecar_session.as_ref()).map(|session| {
            arkret_sdk::ScopeRef::Realm {
                realm_id: session.sidecar_id.clone(),
            }
        })
    });
    let device = scope.bond(move || context.get().device_id);
    let private_probe = crate::views::secure_send::scope_send_probe(
        scope,
        app.clone(),
        private_scope.into(),
        device.into(),
    );
    let preview_app = app.clone();
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    let observed_gate = std::cell::Cell::new(None);
    let preview = scope.bond(move || {
        preview(
            &preview_app,
            controller,
            &context.get(),
            &private_probe.get(),
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            &observed_gate,
        )
    });
    let upload_app = app.clone();
    let upload_owner = scope.downgrade();
    scope.effect(move || {
        let preview = preview.get();
        let context = context.get();
        // The send button blocks during a probe refresh. Do not use that
        // temporary presentation state to cancel and resubmit the same Blob.
        let same_plaintext_scope = preview.route == arkret_sdk::AgentMentionRoute::Shared
            && preview.upload_scope.is_some()
            && probe.get().plaintext_upload_scope == preview.upload_scope;
        let key = format!(
            "{:?}|{:?}|{:?}|{}",
            preview.upload_scope,
            preview.route,
            context.interaction_modes,
            context.selected_channel_security_encrypted && !same_plaintext_scope
        );
        if controller.attachment_target_key.get_untracked() != key {
            controller
                .attachment_target_key
                .revise(|value| *value = key);
            controller
                .attachment_target_revision
                .revise(|value| *value = value.wrapping_add(1));
            if preview.upload_scope.is_some() {
                commands::upload_dropped_attachments(
                    upload_owner.clone(),
                    controller,
                    upload_app.base_url.get_untracked(),
                    context.token.get_untracked(),
                    preview.upload_scope,
                    commands::AttachmentUpload::Restore,
                );
            }
        }
    });
    let request_seen = scope.cage(String::new());
    let input_node = scope.cage(None);
    let request_owner = scope.downgrade();
    scope.effect(move || {
        let context = context.get();
        let Some(request_signal) = context.mention_insert_request else {
            return;
        };
        if !context.mentions_enabled {
            request_signal.revise(|value| *value = None);
            controller
                .mention_picker_state
                .revise(|picker| picker.clear());
            return;
        }
        let Some(request) = request_signal.get() else {
            return;
        };
        // Move focus for the user's mention command. A later participant refresh
        // may resolve the mention after the user has already moved elsewhere.
        if request_seen.get_untracked() != request.request_id {
            request_seen.revise(|value| value.clone_from(&request.request_id));
            if let Some(owner) = request_owner.upgrade()
                && let Some(node) = input_node.get_untracked()
            {
                let _ = owner.action(glory::render::Action::Focus(node));
            }
        }
        let Some(candidate) = request.resolve_candidate(
            &context.participants,
            context.principal_id.as_str(),
            &context.public_agent_ids,
        ) else {
            return;
        };
        request_signal.revise(|value| *value = None);
        let text = controller.draft.get_untracked();
        let updated = controller.mention_picker_state.revise(|picker| {
            let updated = picker.select(candidate, &text, None);
            picker.close();
            updated
        });
        controller.update_draft(updated);
    });
    let send_app = app.clone();
    let send_target = controller.draft_strand_id.get_untracked();
    let send_target_bound = arkret_sdk::StrandId::new(send_target.clone()).is_ok();
    let send: Rc<dyn Fn(bool)> = Rc::new(move |secure| {
        if !send_target_bound
            || !available.get_untracked()
            || controller.selected_channel.get_untracked() != send_target
        {
            return;
        }
        let current = preview.get_untracked();
        if secure {
            if current.secure_enabled {
                send::secure(send_app.clone(), controller, context.get_untracked());
            }
        } else if current.plain_enabled {
            send::plaintext(send_app.clone(), controller, context.get_untracked());
        }
    });
    let editor = interaction::Editor::new(scope, controller, input_node, context);
    let markdown_preview_open = scope.cage(false);
    let bound_channel = controller.draft_strand_id.get_untracked();
    scope.effect(move || {
        if controller.draft.get().is_empty() || controller.selected_channel.get() != bound_channel {
            markdown_preview_open.revise(|open| *open = false);
        }
    });
    let preview_app = app.clone();
    let markdown_preview = reactive_distinct(markdown_preview_open, move |scope, open| {
        if !open {
            return empty();
        }
        let render_app = preview_app.clone();
        let owner = scope.downgrade();
        let body = reactive_distinct(controller.draft, move |scope, draft| {
            let html = crate::content::renderer::markdown_to_safe_html(&draft);
            crate::content::render_blocks(
                scope,
                render_app.clone(),
                &[crate::content::ContentBlock::Markdown(html)],
            )
        });
        let close = super::native::icon_button(
            "x",
            preview_app.translated(scope, "common.close"),
            "markdown-preview-close",
            true,
            move || {
                if let (Some(owner), Some(node)) = (owner.upgrade(), input_node.get_untracked()) {
                    let _ = owner.action(glory::render::Action::Focus(node));
                }
                markdown_preview_open.revise(|open| *open = false);
            },
        );
        let title = paragraph(
            "markdown-preview-label",
            preview_app.translated(scope, "chat.composer.markdown_preview"),
        );
        block(
            "composer-markdown-preview",
            vec![
                line("markdown-preview-heading", vec![title, close]),
                block("markdown-preview-body", vec![body]),
            ],
        )
    });
    let ordinary = deferred_plaintext::bind(
        scope,
        app.clone(),
        controller,
        context,
        preview,
        probe,
        available,
        send.clone(),
    );
    let keyboard_send = ordinary.activate.clone();
    let cancel_wait = ordinary.cancel;
    let change_app = app.clone();
    let input = bound_composer_input(
        scope,
        ComposerInputProps {
            #[cfg(not(target_arch = "wasm32"))]
            composing: editor.composing,
            selected_channel: controller.selected_channel,
            bound_channel: controller.draft_strand_id.get_untracked(),
            draft: controller.draft,
            storage_status: scope.bond(move || controller.draft_storage_status()).into(),
            available,
            node_ref: input_node,
        },
        move |value| {
            edit_draft(
                change_app.clone(),
                controller,
                &context.get_untracked(),
                value,
                editor,
            )
        },
        move |command| {
            if command == glory::render::KeyboardCommand::Dismiss {
                cancel_wait();
                controller
                    .mention_picker_state
                    .revise(|picker| picker.close());
                controller.attachment_menu_open.revise(|open| *open = false);
                markdown_preview_open.revise(|open| *open = false);
                return;
            }
            if command != glory::render::KeyboardCommand::Submit {
                return;
            }
            if controller.mention_picker_state.get_untracked().open {
                if let Some(candidate) = mention_matches(controller, &context.get_untracked())
                    .into_iter()
                    .next()
                {
                    editor.select(controller, candidate);
                }
            } else {
                keyboard_send();
            }
        },
    );
    let hint_app = app.clone();
    let hint = reactive_distinct(
        scope.bond(move || controller.draft.get().is_empty()),
        move |scope, visible| {
            if !visible {
                return empty();
            };
            paragraph(
                "chat-input-hint",
                hint_app.translated(scope, "chat.composer.placeholder"),
            )
        },
    );
    #[cfg(target_arch = "wasm32")]
    let input = block(
        "chat-input-host",
        vec![input, hint, editor.formatting_tools(scope, &app)],
    );
    #[cfg(not(target_arch = "wasm32"))]
    let input = editor.native_input_host(
        scope,
        app.clone(),
        controller,
        context,
        input_node,
        available,
        vec![input, hint],
    );
    let scheduled = scope.cage(false);
    let mention_app = app.clone();
    let mention_tool = reactive_distinct(
        scope.bond(move || context.get().mentions_enabled),
        move |scope, visible| {
            if !visible {
                return empty();
            }
            button(
                mention_app.translated(scope, "chat.composer.mention_member"),
                "secondary attachment-menu-item mention-trigger-button",
                true,
                move || {
                    controller.attachment_menu_open.revise(|open| *open = false);
                    editor.start_mention(controller);
                },
            )
        },
    );
    let mut tools = vec![super::native::icon_button(
        "plus",
        app.translated(scope, "chat.composer.more_actions"),
        "secondary composer-tool-button attachment-menu-button",
        true,
        move || {
            controller
                .attachment_menu_open
                .revise(|value| *value = !*value)
        },
    )];
    let menu_app = app.clone();
    let owner = scope.downgrade();
    let mut menu_items = vec![
        mention_tool,
        button(
            app.translated(scope, "chat.composer.markdown_preview"),
            "secondary attachment-menu-item composer-preview-toggle",
            scope.bond(move || {
                controller.attachment_menu_open.get() && !controller.draft.get().trim().is_empty()
            }),
            move || {
                controller.attachment_menu_open.revise(|open| *open = false);
                markdown_preview_open.revise(|open| *open = true);
                if let (Some(owner), Some(node)) = (owner.upgrade(), input_node.get_untracked()) {
                    let _ = owner.action(glory::render::Action::Focus(node));
                }
            },
        ),
        reactive_distinct(
            scope.bond(move || preview.get().polls_available),
            move |scope, visible| {
                if !visible {
                    return empty();
                }
                button(
                    menu_app.translated(scope, "chat.composer.create_poll"),
                    "secondary attachment-menu-item attachment-menu-poll",
                    scope.bond(move || {
                        controller.attachment_menu_open.get() && preview.get().polls_enabled
                    }),
                    move || {
                        controller
                            .attachment_menu_open
                            .revise(|value| *value = false);
                        controller.poll_draft.revise(|draft| {
                            *draft = Some(crate::messaging::polls::PollDraft::new())
                        });
                    },
                )
            },
        ),
    ];
    #[cfg(target_arch = "wasm32")]
    menu_items.push(attachment_file_control(
        scope,
        app.clone(),
        controller,
        context,
        preview,
        available,
        true,
    ));
    #[cfg(not(target_arch = "wasm32"))]
    {
        let upload_app = app.clone();
        let upload_owner = scope.downgrade();
        menu_items.push(button(
            app.translated(scope, "chat.composer.add_attachment"),
            "secondary attachment-menu-item attachment-file-picker",
            scope.bond(move || {
                controller.attachment_menu_open.get() && preview.get().upload_scope.is_some()
            }),
            move || {
                controller
                    .attachment_menu_open
                    .revise(|value| *value = false);
                let app = upload_app.clone();
                let upload_owner = upload_owner.clone();
                let target = preview.get_untracked().upload_scope;
                let context = context.get_untracked();
                super::task::chat_task(app.clone(), async move {
                    match files::choose_files().await {
                        Ok(files) => commands::upload_dropped_attachments(
                            upload_owner.clone(),
                            controller,
                            app.base_url.get_untracked(),
                            context.token.get_untracked(),
                            target,
                            commands::AttachmentUpload::Files(files),
                        ),
                        Err(error) => controller
                            .compose_upload_status
                            .revise(|value| *value = error.to_string()),
                    }
                });
            },
        ));
    }
    let schedule_app = app.clone();
    menu_items.push(reactive_distinct(
        scope.bond(move || preview.get().schedule_available),
        move |scope, visible| {
            if !visible {
                return empty();
            }
            button(
                schedule_app.translated(scope, "chat.composer.schedule_message"),
                "secondary attachment-menu-item open-scheduled-send-panel-button",
                true,
                move || {
                    controller.attachment_menu_open.revise(|open| *open = false);
                    scheduled.revise(|value| *value = !*value);
                },
            )
        },
    ));
    // Keep the official file control alive after the popup closes: active reads
    // use its accepted grant. CSS removes the popup from layout and focus.
    tools.push(Box::new(
        view()
            .class(scope.bond(move || {
                if controller.attachment_menu_open.get() {
                    "attachment-menu".to_owned()
                } else {
                    "attachment-menu attachment-menu-hidden".to_owned()
                }
            }))
            .fill(menu_items),
    ));
    let audience = composer_audience_hint(app.clone(), scope.bond(move || preview.get().route));
    let reply_app = app.clone();
    let reply_source = scope.bond(move || {
        let current = context.get();
        controller.reply_to_message.get().map(|reply| {
            chat_reply_quote_preview_attributed(
                &controller.messages.get(),
                &reply,
                current.principal_id.as_str(),
                &current.account_display_label,
                &current.participants,
            )
        })
    });
    let reply = reactive_distinct(reply_source, move |scope, reply| {
        let Some(reply) = reply else { return empty() };
        let quote = match reply {
            Some(preview) => {
                let header = if preview.is_ghost {
                    line(
                        "chat-reply-quote-head",
                        vec![
                            paragraph("chat-reply-quote-name", preview.author_name),
                            paragraph(
                                "badge member-badge member-badge-ghost chat-reply-quote-ghost-badge",
                                reply_app.translated(scope, "realm_admin.roster.keyless_ghost"),
                            ),
                        ],
                    )
                } else {
                    paragraph("chat-reply-quote-name", preview.author_name)
                };
                block(
                    "chat-reply-quote",
                    vec![header, paragraph("chat-reply-quote-body", preview.body)],
                )
            }
            None => paragraph(
                "chat-reply-quote chat-reply-quote-missing",
                reply_app.translated(scope, "chat.composer.reply_missing"),
            ),
        };
        line(
            "chat-reply-quote-banner chat-reply-banner",
            vec![
                quote,
                button(
                    reply_app.translated(scope, "common.cancel"),
                    "secondary reply-cancel-button",
                    true,
                    move || controller.reply_to_message.revise(|value| *value = None),
                ),
            ],
        )
    });
    let mention_context = context;
    let mentions = mention_picker(scope, app.clone(), controller, mention_context, editor);
    let chip_source = scope.bond(move || controller.mention_picker_state.get().inserted);
    let chip_app = app.clone();
    let chips = reactive_distinct(chip_source, move |scope, chips| {
        if chips.is_empty() {
            return empty();
        }
        line(
            "mention-chip-row",
            chips
                .into_iter()
                .map(|chip| {
                    let label = format!("@{}", chip.insert_label());
                    let member = chip.insert_label().to_owned();
                    let remove_label = chip_app.translated_args(
                        scope,
                        "chat.composer.remove_mention",
                        move || vec![("member", member.clone())],
                    );
                    let mut children: Vec<View> =
                        vec![Box::new(text().class("mention-chip-label").content(label))];
                    if !chip.subtitle.is_empty() {
                        children.push(Box::new(
                            text().class("mention-chip-subtitle").content(chip.subtitle),
                        ));
                    }
                    let id = chip.subject_account_id;
                    let identity = format!(
                        "Principal: {} · Station: {}",
                        id.principal_id, id.station_id
                    );
                    use sha2::Digest;
                    let identity_id = match glory::render::SemanticId::new(format!(
                        "mention-recipient-{}",
                        hex::encode(sha2::Sha256::digest(id.to_string().as_bytes()))
                    )) {
                        Ok(id) => id,
                        Err(error) => {
                            scope.report_error(error);
                            return empty();
                        }
                    };
                    let described_by = identity_id.clone();
                    children.push(Box::new(
                        text()
                            .class("sr-only mention-chip-identity")
                            .content(identity)
                            .semantics(Some(Box::new(glory::render::Semantics {
                                id: Some(identity_id),
                                ..Default::default()
                            }))),
                    ));
                    children.push(Box::new(
                        sapid::button()
                            .unstyled()
                            .name(remove_label)
                            .class("mention-chip-remove")
                            .fill(text().content("×"))
                            .on(glory::render::EventKind::Activate, move |_| {
                                controller
                                    .mention_picker_state
                                    .revise(|picker| picker.remove(&id))
                            }),
                    ));
                    Box::new(
                        view()
                            .role(glory::render::Role::Group)
                            .class("mention-chip")
                            .semantics(Some(Box::new(glory::render::Semantics {
                                described_by: Some(described_by),
                                ..Default::default()
                            })))
                            .fill(children),
                    ) as View
                })
                .collect(),
        )
    });
    let attachments = reactive_distinct(controller.attachments, move |_, attachments| {
        if attachments.is_empty() {
            return empty();
        }
        block(
            "compose-attachments",
            attachments
                .into_iter()
                .map(|attachment| {
                    let id = attachment.id;
                    line(
                        "compose-attachment",
                        vec![
                            plain(attachment.content.body),
                            button(
                                "Remove",
                                "secondary remove-compose-attachment",
                                true,
                                move || commands::discard_draft_attachment(controller, id.clone()),
                            ),
                        ],
                    )
                })
                .collect(),
        )
    });
    let retry_app = app.clone();
    let retry_owner = scope.downgrade();
    let retry = reactive_distinct(controller.compose_upload_failed, move |scope, failed| {
        if !failed {
            return empty();
        }
        let retry_app = retry_app.clone();
        let upload_owner = retry_owner.clone();
        Box::new(
            sapid::button()
                .unstyled()
                .label(retry_app.translated(scope, "chat.composer.retry_attachments"))
                .class("secondary retry-attachment-upload")
                .enabled(
                    scope.bond(move || preview.get().upload_scope.is_some() && available.get()),
                )
                .on(glory::render::EventKind::Activate, move |_| {
                    commands::upload_dropped_attachments(
                        upload_owner.clone(),
                        controller,
                        retry_app.base_url.get_untracked(),
                        context.get_untracked().token.get_untracked(),
                        preview.get_untracked().upload_scope,
                        commands::AttachmentUpload::Retry,
                    )
                }),
        ) as View
    });
    let upload_status = line(
        "compose-upload-progress",
        vec![
            Box::new(text().content(controller.compose_upload_status)),
            retry,
        ],
    );
    let poll = poll_composer(scope, app.clone(), controller, context, preview);
    let scheduled_context = context;
    let scheduled_app = app.clone();
    let scheduled_panel = scheduled_send_surface(scheduled, move |scope| {
        let context = scheduled_context.get_untracked();
        let generation = scheduled_app.session_generation.get_untracked();
        let account = scheduled_app.active_account.get_untracked();
        let realm_id = context.selected_realm_id.clone();
        let strand_id = controller.selected_channel.get_untracked();
        let authority = context.authority.clone();
        let device_id = context.device_id.clone();
        let current_app = scheduled_app.clone();
        let writable = scope.bond(move || {
            let _ = current_app.session_generation.get();
            let _ = current_app.active_account.get();
            let current = scheduled_context.get();
            let available = preview.get();
            available.schedule_available
                && available.plain_enabled
                && current.selected_realm_id == realm_id
                && controller.selected_channel.get() == strand_id
                && current.authority == authority
                && current.device_id == device_id
                && current_app.session_matches(generation, &account)
        });
        super::scheduled_send_panel::scheduled_send_panel(
            scope,
            scheduled_app.clone(),
            super::scheduled_send_panel::ScheduledSendPanelContext {
                realm_id: context.selected_realm_id,
                strand_id: controller.selected_channel.get_untracked(),
                authority: context.authority,
                device_id: context.device_id,
                token: context.token,
                draft: controller.draft,
                status_msg: controller.status_msg,
                writable: writable.into(),
            },
        )
    });
    // Approval can finish before the durable MLS read. Keep one intent
    // bound to the exact draft and approved audience until that read settles.
    #[derive(Clone)]
    struct ApprovedDraft {
        versions: (u64, u64, u64),
        attachments: u64,
        reply: u64,
        device: arkret_sdk::DeviceId,
        project: String,
        view: arkret_sdk::SidecarView,
        epoch: u64,
    }
    let approved = scope.cage(None::<Rc<ApprovedDraft>>);
    let resume_send = send.clone();
    let resume_app = app.clone();
    scope.effect(move || {
        let Some(intent) = approved.get() else { return };
        let current = context.get();
        let probe = private_probe.get();
        let preview = preview.get();
        let view = &intent.view;
        let valid = current.authority == view.sidecar.controller_account_id
            && current.device_id == intent.device
            && current.selected_realm_id == intent.project
            && crate::identity::device_directory::session_cache_epoch() == intent.epoch
            && preview.route == arkret_sdk::AgentMentionRoute::Sidecar
            && current.active_sidecar_session.as_ref().is_some_and(|host| {
                host.sidecar_id == view.sidecar.id
                    && host.matches_route(&intent.project, &controller.selected_channel.get())
                    && host.mls_context.as_ref() == Some(&view.mls_context)
                    && host.effective_endpoints == view.effective_endpoints
            })
            && commands::PendingSidecarDraftFence::capture(
                controller.draft,
                controller.mention_picker_state,
                controller.selected_channel,
            )
            .versions
                == Some(intent.versions)
            && controller.attachments.try_version().ok() == Some(intent.attachments)
            && controller.reply_to_message.try_version().ok() == Some(intent.reply)
            && !controller.sidecar_send_pending.get()
            && !current.sidecar_route_pending.get()
            && resume_app
                .state_store
                .read(|store| crate::sidecar::host_ready(store, view));
        if valid && probe.checking {
            trace_private_send_stage("private_approval_wait_for_gate");
            return;
        }
        approved.revise(|value| *value = None);
        if valid
            && preview.secure_enabled
            && matches!(
                probe.gate,
                Some(crate::mls::send_gate::MlsSendGate::Encrypted(_))
            )
        {
            trace_private_send_stage("private_approval_resume");
            resume_send(true);
        } else {
            trace_private_send_stage("private_approval_cancelled");
        }
    });
    let secure_send = send;
    let label_app = app.clone();
    let label = scope.bond(move || {
        let preview = preview.get();
        label_app.tr(
            if controller.sidecar_send_pending.get() && preview.pending {
                "chat.composer.sending"
            } else if preview.pending {
                "chat.composer.opening"
            } else {
                "chat.send"
            },
        )
    });
    let primary = primary_send_action(
        scope,
        label,
        scope.bond(move || {
            let preview = preview.get();
            (!controller.draft.get().trim().is_empty() || !controller.attachments.get().is_empty())
                && (ordinary.can_wait.get()
                    || if preview.plaintext {
                        preview.plain_enabled
                    } else {
                        preview.secure_enabled
                    })
        }),
        scope.bond(move || {
            let preview = preview.get();
            ordinary.waiting.get()
                || preview.pending
                || (matches!(preview.route, arkret_sdk::AgentMentionRoute::Sidecar)
                    && private_probe.get().checking)
        }),
        scope.bond(move || {
            let current = context.get();
            let preview = preview.get();
            if matches!(preview.route, arkret_sdk::AgentMentionRoute::Sidecar) {
                private_probe.get().checking
            } else {
                ordinary.can_wait.get() || current.send_readiness_checking
            }
        }),
        move || (ordinary.activate)(),
    );
    let secure = reactive_distinct(
        scope.bond(move || preview.get().plaintext),
        move |scope, visible| {
            if visible {
                let send = secure_send.clone();
                button(
                    "Send secure",
                    "secondary send-e2ee-move-button",
                    scope.bond(move || preview.get().secure_enabled),
                    move || send(true),
                )
            } else {
                empty()
            }
        },
    );
    let private_access = access::controls(scope, app.clone(), controller, context, preview);
    let enrollment_app = app.clone();
    let enrollment = reactive_distinct(controller.sidecar_enrollment, move |scope, pending| {
        let Some(pending) = pending else {
            return empty();
        };
        let current = context.get_untracked();
        if current.authority != pending.owner
            || current.selected_realm_id != pending.project
            || controller.selected_channel.get_untracked() != pending.strand
        {
            return empty();
        }
        let label = pending
            .agents
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let all = pending
            .permissions
            .iter()
            .map(|a| format!("{} (#{})", a.agent_account_id, a.admission_generation))
            .collect::<Vec<_>>()
            .join(", ");
        let key = if pending.draft_versions.is_some() {
            "chat.sidecar.approve_and_send"
        } else {
            "chat.sidecar.enable_private_reply"
        };
        let client_app = enrollment_app.clone();
        let label = enrollment_app.translated_args(scope, key, move || {
            vec![("agents", label.clone()), ("audience", all.clone())]
        });
        let mut editor = access::editor(scope, enrollment_app.clone(), controller, &pending);
        editor.push(button(
            label,
            "primary sidecar-approve",
            pending.needs_confirmation || pending.original != pending.permissions,
            move || {
                if controller.sidecar_enrollment.get_untracked().as_ref() != Some(&pending) {
                    return;
                }
                let current = context.get_untracked();
                if current.authority != pending.owner
                    || controller.selected_channel.get_untracked() != pending.strand
                    || current.selected_realm_id != pending.project
                {
                    return;
                }
                let base = client_app.base_url.get_untracked();
                let token = current.token.get_untracked();
                let selection = pending.clone();
                let epoch = crate::identity::device_directory::session_cache_epoch();
                let attachments = controller.attachments.try_version().ok();
                let reply = controller.reply_to_message.try_version().ok();
                let draft = commands::PendingSidecarDraftFence::capture(
                    controller.draft,
                    controller.mention_picker_state,
                    controller.selected_channel,
                );
                let resume_requested = selection.draft_versions.is_some()
                    && selection.draft_versions == draft.versions;
                let client = client_app.clone();
                let owner = selection.owner.clone();
                let device = current.device_id.clone();
                let project = selection.project.clone();
                let routing = current.sidecar_route_pending;
                if routing.get_untracked() {
                    return;
                }
                routing.revise(|value| *value = true);
                let state_store = client_app.state_store.handle();
                controller.sidecar_enrollment.revise(|value| *value = None);
                super::task::dispatch(async move {
                    let result =
                        crate::transport::auth::with_authed_api(&base, token, |api| async move {
                            crate::transport::agent_interaction::save_private_access(
                                &api,
                                &api.sdk_http_client()?,
                                &selection,
                                state_store,
                            )
                            .await
                        })
                        .await;
                    if !routing.is_alive() {
                        return;
                    }
                    if let Ok(view) = &result
                        && resume_requested
                    {
                        trace_private_send_stage("private_approval_wait_for_window");
                        let wait = super::await_private_audience(
                            &client.state_store.handle(),
                            view,
                            || {
                                routing.is_alive()
                                    && approved.is_alive()
                                    && crate::identity::device_directory::session_cache_epoch()
                                        == epoch
                            },
                        )
                        .await;
                        if !routing.is_alive() {
                            return;
                        }
                        if let Err(error) = wait {
                            trace_private_send_stage("private_approval_window_unavailable");
                            routing.revise(|value| *value = false);
                            controller
                                .status_msg
                                .revise(|value| *value = error.to_string());
                            return;
                        }
                    }
                    routing.revise(|value| *value = false);
                    let view = match result {
                        Ok(view) => view,
                        Err(error) => {
                            trace_private_send_stage("private_approval_failed");
                            controller
                                .status_msg
                                .revise(|value| *value = error.display());
                            return;
                        }
                    };
                    let Some(((versions, attachments), reply)) =
                        draft.versions.zip(attachments).zip(reply)
                    else {
                        return;
                    };
                    if !resume_requested || !draft.finish() || !approved.is_alive() {
                        trace_private_send_stage("private_approval_no_current_draft");
                        return;
                    }
                    let current = context.get_untracked();
                    if current.authority != owner
                        || current.device_id != device
                        || current.selected_realm_id != project
                        || draft_route(controller, &current)
                            != arkret_sdk::AgentMentionRoute::Sidecar
                        || !client
                            .state_store
                            .read(|store| crate::sidecar::host_ready(store, &view))
                    {
                        trace_private_send_stage("private_approval_context_changed");
                        return;
                    }
                    if let Some(mut host) = client.hosted_sidecar.get_untracked() {
                        if host.controller_account_id != owner
                            || host.sidecar_id != view.sidecar.id
                            || !host.matches_route(
                                &project,
                                &controller.selected_channel.get_untracked(),
                            )
                        {
                            trace_private_send_stage("private_approval_route_changed");
                            return;
                        }
                        host.native_mls_ready = true;
                        host.mls_context = Some(view.mls_context.clone());
                        host.effective_endpoints = view.effective_endpoints.clone();
                        host.access_readiness = view.access_readiness;
                        client.hosted_sidecar.revise(|value| *value = Some(host));
                    }
                    approved.revise(|value| {
                        *value = Some(Rc::new(ApprovedDraft {
                            versions,
                            attachments,
                            reply,
                            device,
                            project,
                            view,
                            epoch,
                        }))
                    });
                });
            },
        ));
        block("sidecar-permission-editor", editor)
    });
    let storage_app = app.clone();
    let storage_error =
        reactive_distinct(
            scope.bond(move || controller.draft_storage_status() == "error"),
            move |scope, failed| {
                if failed {
                    Box::new(
                        view()
                            .class("draft-storage-error")
                            .role(glory::render::Role::Alert)
                            .fill(text().content(
                                storage_app.translated(scope, "compose.draft_storage_error"),
                            )),
                    )
                } else {
                    empty()
                }
            },
        );
    #[cfg(target_arch = "wasm32")]
    let drop_target = attachment_file_control(
        scope,
        app.clone(),
        controller,
        context,
        preview,
        available,
        false,
    );
    #[cfg(not(target_arch = "wasm32"))]
    let drop_target = empty();
    block(
        format!(
            "discussion-composer chat-composer composer-instance-{}",
            editor.id
        ),
        vec![
            audience,
            paragraph(
                "muted composer-send-diagnostic",
                scope.bond(move || preview.get().title),
            ),
            private_access,
            enrollment,
            reply,
            storage_error,
            chips,
            upload_status,
            attachments,
            poll,
            scheduled_panel,
            markdown_preview,
            block(
                "composer-input-surface",
                vec![
                    line("composer-tools", tools),
                    input,
                    line("composer-send-actions", vec![primary, secure]),
                    mentions,
                    drop_target,
                ],
            ),
        ],
    )
}

mod editors;
use editors::{edit_draft, mention_matches, mention_picker, poll_composer};

mod attachment_preview;
pub(super) use attachment_preview::scheduled_send_surface;
use attachment_preview::{bound_composer_input, preview};
