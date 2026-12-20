use super::*;

/// Send a message into a plaintext Strand.
///
/// Only already-structured mentions with complete AccountIds enter the wire;
/// raw controller/slug text is inert under 0364 D2.
pub(in super::super) fn send_plaintext_message(
    controller: ChatController,
    frontier_state: Cage<String>,
    request: PlaintextSendRequest,
) {
    let messages = controller.messages;
    let status_msg = controller.status_msg;
    let chat_draft = controller.draft;
    let attachment_drafts = controller.attachments.get_untracked().clone();
    let mut pending_draft = PendingComposerDraft::new(controller, &request.local_id, &request.body);
    let Some(application) = application_context(controller) else {
        return;
    };
    let state_store = application.state_store.clone();
    // A verified-current refresh can replace the composer send Button.
    // Its in-flight write belongs to the controller's message list.
    super::super::super::task::dispatch(async move {
        let PlaintextSendRequest {
            base_url,
            api_token,
            wait_for,
            realm_id,

            strand_id,
            actor,
            local_id,
            body,
            reply_to,
            mentions,
            shared_agent_targets,
        } = request;
        messages.revise(|values| {
            if let Some(found) = values
                .iter_mut()
                .find(|candidate| candidate.matches_id_or_protocol(&local_id))
            {
                found.mentions = mentions.clone();
            }
        });
        if let Err(error) = crate::transport::agent_interaction::require_public_targets(
            &base_url,
            api_token.clone(),
            &realm_id,
            shared_agent_targets.clone(),
        )
        .await
        {
            fail_optimistic_chat_send(
                messages,
                chat_draft,
                status_msg,
                &local_id,
                &body,
                format!("Send blocked: {error:#}"),
            );
            return;
        }
        let content = match chat_content_block_for_body_with_upload(
            &base_url,
            api_token.clone(),
            wait_for.clone(),
            &realm_id,
            &body,
        )
        .await
        {
            Ok(content) => content,
            Err(error) => {
                fail_optimistic_send_row(messages, &local_id, format!("send failed: {error:#}"));
                {
                    let next_value = format!("send failed: {error:#}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        if let Err(error) = crate::transport::agent_interaction::require_public_targets(
            &base_url,
            api_token.clone(),
            &realm_id,
            shared_agent_targets,
        )
        .await
        {
            fail_optimistic_chat_send(
                messages,
                chat_draft,
                status_msg,
                &local_id,
                &body,
                format!("Send blocked: {error:#}"),
            );
            return;
        }
        let content = match chat_content_with_mentions(&body, content, &mentions) {
            Ok(content) => content,
            Err(error) => {
                fail_optimistic_send_row(messages, &local_id, format!("send failed: {error:#}"));
                {
                    let next_value = format!("send failed: {error:#}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let local_operation_id =
            crate::operation::LocalOperationId::from_holder_key(local_id.clone()).to_string();
        let api = match authed_api_with_sync(&base_url, api_token, wait_for) {
            Ok(api) => api,
            Err(error) => {
                fail_optimistic_send_row(messages, &local_id, format!("send failed: {error:#}"));
                {
                    let next_value = format!("send failed: {error:#}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let scope = match arkret_sdk::RealmId::new(realm_id.clone())
            .map(|realm_id| arkret_sdk::ScopeRef::Realm { realm_id })
        {
            Ok(scope) => scope,
            Err(error) => {
                fail_optimistic_send_row(messages, &local_id, format!("send failed: {error}"));
                {
                    let next_value = format!("send failed: {error}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let content = match crate::attachments::compose_draft_attachments(
            content,
            &attachment_drafts,
            &scope,
        ) {
            Ok(content) => content,
            Err(error) => {
                fail_optimistic_send_row(messages, &local_id, format!("send failed: {error:#}"));
                {
                    let next_value = format!("send failed: {error:#}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let content_for_store = serde_json::to_value(&content).unwrap_or(serde_json::Value::Null);
        // The §4.5 mention-routing sidecar exists so an encrypted Realm can
        // route a notification without revealing the mentioned DID. A
        // plaintext send already carries `mentions` in the clear, so it gets
        // no sidecar.
        let mention_values_for_store = mention_nodes_to_values(&mentions);
        match send_ordinary_chat_message(
            &api,
            state_store.handle(),
            &realm_id,
            scope,
            &strand_id,
            arkret_sdk::MessageAuthoringContent::Plaintext {
                content,
                metadata: None,
            },
            reply_to.as_deref(),
            local_operation_id.clone(),
        )
        .await
        {
            Ok(resp) => {
                pending_draft.record_send_status(resp.status);
                match serde_json::to_value(AcceptedChatMessageOperation {
                    event_id: &resp.event_id,
                    kind: event_kind_str::MESSAGE_CREATE,
                    actor_id: &actor,
                    body: &body,
                    content: &content_for_store,
                    strand_id: &strand_id,
                    message_id: &local_id,
                    mentions: &mention_values_for_store,
                    reply_to: reply_to.as_deref(),
                    status: &resp.status,
                }) {
                    Ok(raw_operation) => state_store.write(|value| {
                        value.append_raw_operation(
                            local_operation_id.clone(),
                            Some(realm_id),
                            raw_operation,
                        )
                    }),
                    Err(error) => tracing::error!(
                        %error,
                        event_id = %resp.event_id,
                        "accepted chat operation could not be cached"
                    ),
                }
                messages.revise(|values| {
                    if let Some(found) = values
                        .iter_mut()
                        .find(|candidate| candidate.matches_id_or_protocol(&local_id))
                    {
                        found.id = resp.event_id.clone();
                        found.pending = resp.status != garth::SendQueueStatus::Committed;
                        found.failed = false;
                        found.error = None;
                    }
                });
                if resp.status == garth::SendQueueStatus::Committed {
                    {
                        let next_value = resp.event_id.clone();
                        frontier_state.revise(|value| *value = next_value);
                    };
                    let barrier = state_store.read(|value| value.begin_durable_flush());
                    let persisted = match barrier {
                        Ok(barrier) => barrier.wait().await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = persisted {
                        {
                            let next_value = format!(
                                "Message committed, but this device could not save its history: {error}"
                            );
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                }
                {
                    let next_value = if resp.status == garth::SendQueueStatus::Committed {
                        String::new()
                    } else {
                        "Message queued; waiting for server confirmation".to_owned()
                    };
                    status_msg.revise(|value| *value = next_value);
                };
            }
            Err(failure) => {
                pending_draft.record_failure(&failure);
                tracing::warn!(
                    event_id = %local_id,
                    error = %failure,
                    "chat send did not reach an accepted result"
                );
                present_chat_send_failure(
                    messages, status_msg, chat_draft, &local_id, &body, &failure,
                );
            }
        }
    });
}
