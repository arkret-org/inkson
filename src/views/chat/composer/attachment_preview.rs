use super::*;

pub(super) fn preview(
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
        .map(|session| arkret_sdk::ScopeRef::Realm {
            realm_id: session.sidecar_id.clone(),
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

pub(in super::super) fn scheduled_send_surface(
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

pub(super) fn bound_composer_input(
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
        super::super::message_row::presentation_key(&bound)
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
