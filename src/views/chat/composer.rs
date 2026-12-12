use arkret_wire::event_kind_str;

use super::*;

mod access;
mod commands;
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

fn preview(
    app: &crate::presentation::InksonContext,
    controller: ChatController,
    context: &ChatComposerContext,
    probe: &crate::views::secure_send::ScopeSendProbe,
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    observed_gate: &std::cell::Cell<Option<[bool; 15]>>,
) -> Preview {
    let route = draft_route(controller, context);
    let private = route == arkret_sdk::AgentMentionRoute::Sidecar;
    let mixed = route == arkret_sdk::AgentMentionRoute::BlockedMixedPrivateTargets;
    let private_scope = sidecar_session_for_draft(route, context.active_sidecar_session.as_ref())
        .map(|session| arkret_sdk::ScopeRef::Sidecar {
            sidecar_id: session.sidecar_id.clone(),
        });
    let upload_scope = if private {
        private_scope
    } else if mixed {
        None
    } else {
        context
            .selected_channel_info
            .as_ref()
            .and_then(|channel| ordinary_composer_scope(&context.selected_realm_id, channel))
    };
    let unavailable = context
        .selected_channel_info
        .as_ref()
        .is_none_or(|channel| channel.strand_id != controller.selected_channel.get())
        || !controller
            .channels
            .get()
            .iter()
            .any(|channel| channel.strand_id == controller.selected_channel.get());
    let sidecar_blocked = if private
        && context
            .active_sidecar_session
            .as_ref()
            .is_some_and(|h| h.plaintext_ready)
    {
        context.sidecar_send_block_reason.is_some()
            || !matches!(
                probe.gate.as_ref(),
                Some(crate::mls::send_gate::MlsSendGate::Plaintext)
            )
    } else {
        installed_sidecar_send_blocked(
            private,
            context.active_sidecar_session.is_some(),
            context.sidecar_send_block_reason.is_some(),
            probe.gate.as_ref(),
        )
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
    let target_missing = private
        && sidecar_request_targets(
            context.mentions_enabled,
            &mentions,
            &context.participants,
            context.principal_id.as_str(),
        )
        .is_empty();
    let creator_reason = if context.selected_channel_security_encrypted && !private {
        context
            .selected_channel_info
            .as_ref()
            .and_then(|channel| channel.effective_scope(&context.selected_realm_id))
            .map_or(
                Some("Waiting for the conversation's encryption scope."),
                |scope| {
                    app.state_store.read(|store| {
                        crate::mls::creator_bootstrap::creator_scope_mls_bootstrap_pending_reason(
                            store, &scope,
                        )
                    })
                },
            )
    } else {
        None
    };
    let awaiting = controller
        .attachments
        .get()
        .iter()
        .any(|attachment| attachment.pending)
        || unavailable;
    let private_blocked = sidecar_blocked
        || context.sidecar_route_pending.get()
        || controller.sidecar_send_pending.get();
    let plain_enabled = !awaiting
        && !draft_scope_send_blocked(
            route,
            context.selected_realm_pending_mls_binding,
            private_blocked,
        );
    let secure_enabled = !awaiting
        && !draft_scope_send_blocked(
            route,
            context.selected_realm_pending_mls_binding || creator_reason.is_some(),
            private_blocked || target_missing,
        );
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    {
        let coordinates = [
            private,
            mixed,
            unavailable,
            awaiting,
            sidecar_blocked,
            target_missing,
            creator_reason.is_some(),
            private_blocked,
            context.selected_realm_pending_mls_binding,
            context.send_readiness_checking,
            !context.selected_channel_security_encrypted && !private,
            secure_enabled,
            !text.is_empty(),
            context.sidecar_send_block_reason.is_some(),
            context.active_sidecar_session.is_some(),
        ];
        if observed_gate.replace(Some(coordinates)) != Some(coordinates) {
            tracing::warn!(
                phase = "composer_send_gate",
                private,
                mixed,
                unavailable,
                awaiting,
                sidecar_blocked,
                target_missing,
                creator_pending = coordinates[6],
                private_blocked,
                ordinary_pending = coordinates[8],
                readiness_checking = coordinates[9],
                plaintext = coordinates[10],
                secure_enabled,
                draft_nonempty = coordinates[12],
                exchange_blocked = coordinates[13],
                private_session_installed = coordinates[14],
                "public UI readiness"
            );
        }
    }
    let title = if target_missing {
        app.tr("chat.composer.private_target_missing")
    } else if private && context.active_sidecar_session.is_none() {
        app.tr("chat.sidecar.open_and_send")
    } else if private {
        context
            .sidecar_send_block_reason
            .clone()
            .unwrap_or_else(|| app.tr("chat.composer.private_state_pending"))
    } else {
        context
            .selected_realm_pending_mls_binding_reason
            .clone()
            .unwrap_or_else(|| creator_reason.unwrap_or_default().to_owned())
    };
    Preview {
        route,
        upload_scope,
        plaintext: !context.selected_channel_security_encrypted && !private,
        plain_enabled,
        secure_enabled,
        polls_available: !private && !mixed,
        polls_enabled: !unavailable && !context.selected_realm_pending_mls_binding,
        schedule_available: !context.selected_channel_security_encrypted
            && !private
            && !mixed
            && candidates.is_empty(),
        pending: private
            && (controller.sidecar_send_pending.get() || context.sidecar_route_pending.get()),
        title,
    }
}

pub(super) fn scheduled_send_surface(
    open: Cage<bool>,
    render: impl Fn(&Scope) -> View + 'static,
) -> View {
    crate::presentation::widgets::reactive_distinct(open, move |scope, open| {
        if open {
            render(scope)
        } else {
            crate::presentation::widgets::empty()
        }
    })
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
                    files,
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

fn bound_composer_input(
    scope: &Scope,
    props: ComposerInputProps,
    change: impl FnMut(String) + 'static,
    mut on_command: impl FnMut(glory::render::KeyboardCommand) + 'static,
) -> View {
    let ComposerInputProps {
        #[cfg(not(target_arch = "wasm32"))]
        composing,
        selected_channel,
        bound_channel: bound,
        draft,
        storage_status,
        available,
        node_ref,
    } = props;
    let target_is_bound = arkret_sdk::StrandId::new(bound.clone()).is_ok();
    let target_class = format!(
        "chat-input chat-target-{}",
        super::message_row::presentation_key(&bound)
    );
    // The selected target can change before this component is retired. Read
    // that live ownership condition inside the control's event admission too.
    let enabled =
        scope.bond(move || target_is_bound && available.get() && selected_channel.get() == bound);
    let field = sapid::text_field()
        .unstyled()
        .name("Message")
        .class(scope.bond(move || format!("{target_class} is-draft-{}", storage_status.get())))
        .multiline(true)
        .enabled(enabled)
        .node_ref(node_ref)
        .value(draft)
        .on_value_change(change)
        .on(glory::render::EventKind::Keyboard, move |event| {
            if enabled.get_untracked()
                && let glory::render::Event::Keyboard { command, .. } = event
            {
                on_command(command);
            }
        });
    #[cfg(not(target_arch = "wasm32"))]
    let field = field.on(glory::render::EventKind::Composition, move |event| {
        if let glory::render::Event::Composition { active } = event {
            composing.revise(|current| *current = active);
        }
    });
    Box::new(field)
}

pub(super) fn chat_composer(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    available: Cage<bool>,
) -> View {
    use super::native::{block, button};
    use crate::presentation::widgets::{empty, line, paragraph, plain, reactive_distinct};
    let private_scope = scope.bond(move || {
        let context = context.get();
        let route = draft_route(controller, &context);
        sidecar_session_for_draft(route, context.active_sidecar_session.as_ref()).map(|session| {
            arkret_sdk::ScopeRef::Sidecar {
                sidecar_id: session.sidecar_id.clone(),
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
        let key = format!(
            "{:?}|{:?}|{:?}|{}",
            preview.upload_scope,
            preview.route,
            context.interaction_modes,
            context.selected_channel_security_encrypted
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
                    Vec::new(),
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
    let keyboard_send = send.clone();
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
                keyboard_send(!preview.get_untracked().plaintext);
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
                            files,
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
            chat_reply_quote_preview(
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
            Some((name, body)) => block(
                "chat-reply-quote",
                vec![
                    paragraph("chat-reply-quote-name", name),
                    paragraph("chat-reply-quote-body", body),
                ],
            ),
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
                        Vec::new(),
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
    let primary_send = send.clone();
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
                && if preview.plaintext {
                    preview.plain_enabled
                } else {
                    preview.secure_enabled
                }
        }),
        scope.bond(move || {
            let preview = preview.get();
            preview.pending
                || (matches!(preview.route, arkret_sdk::AgentMentionRoute::Sidecar)
                    && private_probe.get().checking)
        }),
        scope.bond(move || {
            let current = context.get();
            let preview = preview.get();
            if matches!(preview.route, arkret_sdk::AgentMentionRoute::Sidecar) {
                private_probe.get().checking
            } else {
                current.send_readiness_checking
            }
        }),
        move || primary_send(!preview.get_untracked().plaintext),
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
            .audience
            .participant_authority
            .desired_agents
            .iter()
            .map(|a| format!("{} (#{})", a.agent_account_id, a.admission_generation))
            .collect::<Vec<_>>()
            .join(", ");
        let key = match pending.audience.encryption_mode {
            arkret_sdk::SidecarEncryptionMode::MlsRequired => "chat.sidecar.enable_private_reply",
            arkret_sdk::SidecarEncryptionMode::PlaintextAllowed => {
                "chat.sidecar.enable_private_reply_plaintext"
            }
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
                let state_store = client_app.state_store.handle();
                controller.sidecar_enrollment.revise(|value| *value = None);
                super::task::dispatch(async move {
                    if let Err(error) = crate::transport::auth::with_authed_sdk_client(
                        &base,
                        token,
                        |http| async move {
                            crate::transport::agent_interaction::save_private_access(
                                &http,
                                &selection,
                                state_store,
                            )
                            .await
                        },
                    )
                    .await
                    {
                        controller
                            .status_msg
                            .revise(|value| *value = error.display());
                    }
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

fn edit_draft(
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
    let target = commands::TypingSignalTarget {
        base_url: app.base_url.get_untracked(),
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

fn mention_matches(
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

fn mention_picker(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    editor: interaction::Editor,
) -> View {
    use super::native::block;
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

fn poll_composer(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    preview: Bond<Preview>,
) -> View {
    use super::native::{block, button, field};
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
