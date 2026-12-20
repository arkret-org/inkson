use super::*;

pub(in super::super) fn send_sidecar_message(
    controller: ChatController,
    request: SidecarSendRequest,
) {
    let Some(application) = application_context(controller) else {
        return;
    };
    let hosted = application.hosted_sidecar;
    send_sidecar_message_with_hosted(controller, hosted, request);
}

pub(super) fn send_sidecar_message_with_hosted(
    controller: ChatController,
    hosted: Cage<Option<crate::sidecar::HostedSidecarState>>,
    request: SidecarSendRequest,
) {
    let messages = controller.messages;
    let status_msg = controller.status_msg;
    let chat_draft = controller.draft;
    let attachment_drafts = controller.attachments.get_untracked().clone();
    let draft_attachments = controller.attachments;
    let picker = controller.mention_picker_state;
    let picker_at_send = picker.get_untracked().clone();
    let sending = controller.sidecar_send_pending;
    if sending.get_untracked() {
        trace_private_send_stage("private_submit_already_pending");
        return;
    }
    let authoring_fence = match crate::transport::auth::AuthoringSessionFence::capture() {
        Ok(fence)
            if crate::presentation::current_context()
                .and_then(|context| context.active_account.try_get().ok().flatten())
                .is_some_and(|active| {
                    active.authority == request.authority && active.device_id == request.device_id
                }) =>
        {
            fence
        }
        _ => {
            trace_private_send_stage("private_submit_session_replaced");
            {
                let next_value =
                    "Private Sidecar message was not sent: account session changed".to_owned();
                status_msg.revise(|value| *value = next_value);
            };
            return;
        }
    };
    {
        let next_value = true;
        sending.revise(|value| *value = next_value);
    };
    messages.revise(|value| {
        value.push(ChatMessage {
            protocol_content: None,
            local_scope: None,
            realm_id: request.session.source_realm_id.clone(),
            id: request.local_id.clone(),
            protocol_message_id: Some(request.local_id.clone()),
            actor_id: crate::mls_api_helpers::local_account_actor_id(&request.actor).ok(),
            sender: request.actor.clone(),
            executed_by: None,
            body: request.body.clone(),
            content_format: Some(arkret_sdk::TextFormat::Markdown),
            timestamp: arkret_canonical::Timestamp::now()
                .utc_datetime()
                .strftime("%H:%M")
                .to_string(),
            created_at: Some(arkret_canonical::Timestamp::now()),
            strand_id: request.session.source_strand_id.clone(),
            reply_to: None,
            reactions: Vec::new(),
            redacted: false,
            edited: false,
            revisions: Vec::new(),
            revision_source: None,
            pending: true,
            failed: false,
            error: None,
            mentions: request.mentions.clone(),
            crypto_state: MessageCryptoState::Plaintext,
        })
    });
    let reply_to = controller.reply_to_message;
    {
        let next_value = None;
        reply_to.revise(|value| *value = next_value);
    };
    let Some(application) = application_context(controller) else {
        return;
    };
    let state_store = application.state_store.clone();
    super::super::super::task::dispatch(async move {
        let SidecarSendRequest {
            base_url,
            api_token,
            session,
            addressed_agent_ids,
            draft_at_send,
            sidecar_strand_id,
            source_event_id,
            actor,
            authority,
            device_id,
            local_id,
            body,
            mentions,
        } = request;
        trace_private_send_stage("private_submit_started");
        let resolved_mentions = mentions;
        let view =
            match crate::transport::auth::authed_api_with_sync(&base_url, api_token.clone(), None)
                .and_then(|api| api.sdk_http_client())
            {
                Ok(http) => garth::sidecar_query::get(
                    &http,
                    &authority,
                    &session.sidecar_id,
                    Some(&session.source_realm_id),
                )
                .await
                .map_err(anyhow::Error::from),
                Err(error) => Err(error),
            };
        let outcome = match view {
            Ok(view) => {
                let modes = require_current_private_targets(
                    &view,
                    &authority,
                    &resolved_mentions,
                    &addressed_agent_ids,
                )
                .and_then(|_| {
                    anyhow::ensure!(
                        session.reviewed_audience_revision
                            == Some(view.audience_state.audience_revision)
                            && session.reviewed_audience.as_ref()
                                == Some(&view.participant_authority)
                            && session.effective_endpoints == view.effective_endpoints
                            && session.plaintext_ready == crate::sidecar::is_plaintext(&view)
                            && session.mls_context.as_ref().map(|c| &c.genesis_event_ref)
                                == view.mls_context.as_ref().map(|c| &c.genesis_event_ref),
                        "Private recipients or protection changed. Review this draft."
                    );
                    authoring_fence.check()
                });
                match modes {
                    Err(error) => Err(error),
                    Ok(()) => {
                        super::super::submit_private_sidecar_message(
                            application.clone(),
                            &base_url,
                            api_token,
                            &actor,
                            &authority,
                            &device_id,
                            &session.source_realm_id,
                            super::super::PrivateOrigin::AgentRequest {
                                attached: &session.source_strand_id,
                                routed: &sidecar_strand_id,
                                anchor: source_event_id.as_deref(),
                                attachments: &attachment_drafts,
                                mentions: &resolved_mentions,
                                agents: &addressed_agent_ids,
                            },
                            &body,
                            state_store,
                            &view,
                        )
                        .await
                    }
                }
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(routed) => {
                draft_attachments.revise(|value| {
                    value.retain(|a| !attachment_drafts.iter().any(|used| used.id == a.id))
                });
                trace_private_send_stage(if routed.history_pending.is_some() {
                    "private_submit_accepted_history_pending"
                } else {
                    "private_submit_accepted_history_verified"
                });
                messages.revise(|values| {
                    if let Some(found) = values
                        .iter_mut()
                        .find(|candidate| candidate.matches_id_or_protocol(&local_id))
                    {
                        found.id = routed.event_id;
                        found.pending = false;
                        found.failed = false;
                        found.error = None;
                        found.mentions = resolved_mentions;
                    }
                });
                {
                    let next_value = match routed.history_pending {
                        Some(reason) => format!(
                            "Private Sidecar message accepted; awaiting verified history: {reason}"
                        ),
                        None => "Private Sidecar message sent".to_owned(),
                    };
                    status_msg.revise(|value| *value = next_value);
                };
                let open_snapshot = hosted.get_untracked().clone();
                if let Some(mut open) = open_snapshot.filter(|open| {
                    authoring_fence.check_session_identity().is_ok()
                        && open.sidecar_id == session.sidecar_id
                        && open.controller_account_id == session.controller_account_id
                        && open.matches_route(&session.source_realm_id, &session.source_strand_id)
                }) {
                    open.addressed_agent_ids = addressed_agent_ids;
                    if hosted.get_untracked().as_ref() != Some(&open) {
                        {
                            let next_value = Some(open);
                            hosted.revise(|value| *value = next_value);
                        };
                    }
                }
                if authoring_fence.check_session_identity().is_ok()
                    && chat_draft.get_untracked().as_str() == draft_at_send
                    && picker.get_untracked() == picker_at_send
                    && controller.selected_channel.get_untracked() == session.source_strand_id
                    && hosted.get_untracked().as_ref().is_some_and(|open| {
                        open.sidecar_id == session.sidecar_id
                            && open.controller_account_id == session.controller_account_id
                            && open
                                .matches_route(&session.source_realm_id, &session.source_strand_id)
                    })
                {
                    {
                        let next_value = String::new();
                        chat_draft.revise(|value| *value = next_value);
                    };
                    picker.revise(|value| value.clear());
                }
            }
            Err(error) => {
                trace_private_send_stage("private_submit_failed");
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &local_id,
                    &body,
                    format!("Private Sidecar message was not sent: {error:#}"),
                )
            }
        }
        {
            let next_value = false;
            sending.revise(|value| *value = next_value);
        };
    });
}
