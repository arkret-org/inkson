use super::*;

impl ChatController {
    pub fn retry_message(self, context: ChatCommandContext, message: ChatMessage) {
        // Re-read the row at dispatch. A receipt or an earlier click may have
        // settled it since the retry control was rendered.
        let Some(message) = self
            .messages
            .get_untracked()
            .into_iter()
            .find(|row| row.matches_id_or_protocol(&message.id) && row.failed && !row.pending)
        else {
            return;
        };
        let Some(original_scope) = message.local_scope.clone() else {
            {
                let next_value = "Original send scope is unavailable. Reopen the original private conversation to compose a request.".to_owned();
                self.status_msg.revise(|value| *value = next_value);
            };
            return;
        };
        if matches!(
            &original_scope,
            arkret_sdk::ScopeRef::Realm { realm_id } if realm_id.as_str() != context.selected_realm_id
        ) {
            {
                let next_value = "Retry this request from its private Sidecar composer.".to_owned();
                self.status_msg.revise(|value| *value = next_value);
            };
            return;
        }
        let shared_agent_targets = if context.private_agent_scope {
            Vec::new()
        } else {
            message
                .mentions
                .iter()
                .filter_map(MentionNode::as_mention)
                .filter(|m| context.known_agent_accounts.contains(&m.subject_account_id))
                .map(|m| m.subject_account_id.clone())
                .collect::<Vec<_>>()
        };
        let local_id = message.id;
        let retry_message_id = message_id_or_new_local_id(&local_id);
        self.messages.revise(|values| {
            if let Some(found) = values
                .iter_mut()
                .find(|candidate| candidate.matches_id_or_protocol(&local_id))
            {
                found.id = retry_message_id.clone();
                found.protocol_message_id = Some(retry_message_id.clone());
                found.pending = true;
                found.failed = false;
                found.error = None;
            }
        });
        {
            let next_value = "Retrying message".to_owned();
            self.status_msg.revise(|value| *value = next_value);
        };
        let Ok(application) = crate::presentation::require_current_context() else {
            let _ = self
                .status_msg
                .try_revise(|status| *status = "The chat window is unavailable.".into());
            return;
        };
        let state_store = application.state_store.clone();
        let mention_values = mention_nodes_to_values(&message.mentions);
        let base_url = context.base_url;
        let authority = context.authority;
        let actor = context.principal_id;
        let device_id = context.device_id;
        let encrypted = context.selected_channel_security_encrypted;
        let api_token = context.token.get();
        let wait_for = None;
        let frontier_state = context.frontier_state;
        let state_store = state_store;
        let mut messages = self.messages;
        let mut status_msg = self.status_msg;
        let message_id_for_lookup = retry_message_id.clone();
        super::super::task::dispatch(async move {
            if let Err(error) = crate::transport::agent_interaction::require_public_targets(
                &base_url,
                api_token.clone(),
                &message.realm_id,
                shared_agent_targets,
            )
            .await
            {
                mark_message_command_failed(
                    &mut messages,
                    &message_id_for_lookup,
                    format!("Retry blocked: {error:#}"),
                );
                {
                    let next_value = format!("Retry blocked: {error:#}");
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }

            let content = match chat_content_block_for_body_with_upload(
                &base_url,
                api_token.clone(),
                wait_for.clone(),
                &message.realm_id,
                &message.body,
            )
            .await
            {
                Ok(content) => content,
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id_for_lookup,
                        format!("send failed: {error:#}"),
                    );
                    {
                        let next_value = format!("send failed: {error:#}");
                        status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            if encrypted {
                let content_value = match sdk_payload_value(
                    content.to_value(),
                    "chat retry encrypted content block serialize",
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            format!("send failed: {error:#}"),
                        );
                        {
                            let next_value = format!("send failed: {error:#}");
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
                let content_bytes = match serde_json::to_vec(&content_value) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            format!("send failed: {error}"),
                        );
                        {
                            let next_value = format!("send failed: {error}");
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
                let api = match authed_api_with_sync(&base_url, api_token.clone(), wait_for) {
                    Ok(api) => api,
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            format!("send failed: {error}"),
                        );
                        {
                            let next_value = format!("Message send failed: {error}");
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
                let build = match crate::views::secure_send::build_secure_send(
                    &api,
                    &state_store.handle(),
                    &message.realm_id,
                    &authority,
                    actor.as_str(),
                    &device_id,
                    &message.strand_id,
                    &retry_message_id,
                    message.reply_to.as_deref(),
                    &content_bytes,
                    None,
                    None,
                )
                .await
                {
                    Ok(build) => build,
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            error.clone(),
                        );
                        {
                            let next_value = format!("Message send failed: {error}");
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
                let local_operation_id = build.message_local_operation_id.to_string();
                let outcome = crate::views::secure_send::submit_secure_send(
                    application.clone(),
                    &api,
                    &state_store.handle(),
                    build,
                    &message.realm_id,
                )
                .await;
                match outcome {
                    crate::views::secure_send::SecureSendOutcome::Sent { event_id, status } => {
                        state_store.write(|value| {
                            value.mark_message_retry_replacement(
                                &message.realm_id,
                                &local_id,
                                &event_id,
                            )
                        });
                        let protocol_message_id = arkret_sdk::EventId::new(event_id.clone())
                            .ok()
                            .map(|event_id| {
                                arkret_sdk::MessageId::from_event_id(&event_id).to_string()
                            })
                            .unwrap_or_else(|| retry_message_id.clone());
                        state_store.write(|value| {
                            value.append_raw_operation(
                                local_operation_id,
                                Some(message.realm_id.clone()),
                                json!({
                                    "event_id": event_id.clone(),
                                    "kind": event_kind_str::MESSAGE_CREATE,
                                    "actor_id": actor,
                                    "strand_id": message.strand_id.clone(),
                                    "message_id": protocol_message_id.clone(),
                                    "encrypted_content": true,
                                    "status": status,
                                }),
                            )
                        });
                        state_store.write(|value| {
                            value.save_private_plaintext(
                                &message.realm_id,
                                &message.strand_id,
                                &format!("message:{protocol_message_id}"),
                                &message.body,
                            )
                        });
                        messages.revise(|values| {
                            if let Some(found) = values.iter_mut().find(|candidate| {
                                candidate.matches_id_or_protocol(&message_id_for_lookup)
                            }) {
                                found.id = event_id.clone();
                                found.protocol_message_id = Some(protocol_message_id);
                                found.pending = status != garth::SendQueueStatus::Committed;
                                found.failed = false;
                                found.error = None;
                            }
                        });
                        if status == garth::SendQueueStatus::Committed {
                            {
                                let next_value = event_id;
                                frontier_state.revise(|value| *value = next_value);
                            };
                        }
                        {
                            let next_value = if status == garth::SendQueueStatus::Committed {
                                String::new()
                            } else {
                                "Message queued; waiting for server confirmation".to_owned()
                            };
                            status_msg.revise(|value| *value = next_value);
                        };
                    }
                    crate::views::secure_send::SecureSendOutcome::MessageFailed { message } => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            message.clone(),
                        );
                        {
                            let next_value = format!("Message send failed: {message}");
                            status_msg.revise(|value| *value = next_value);
                        };
                    }
                    crate::views::secure_send::SecureSendOutcome::MessageAuthoringFailed {
                        failure,
                    } => {
                        present_retry_send_failure(
                            &mut messages,
                            &mut status_msg,
                            &message_id_for_lookup,
                            &failure,
                        );
                    }
                }
                return;
            }
            let content =
                match chat_content_with_mentions(&message.body, content, &message.mentions) {
                    Ok(content) => content,
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id_for_lookup,
                            format!("send failed: {error:#}"),
                        );
                        {
                            let next_value = format!("send failed: {error:#}");
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
            let content_for_store =
                serde_json::to_value(&content).unwrap_or(serde_json::Value::Null);
            let local_operation_id =
                crate::operation::LocalOperationId::from_holder_key(retry_message_id.clone())
                    .to_string();
            let api = match crate::transport::auth::authed_api_with_sync(
                &base_url, api_token, wait_for,
            ) {
                Ok(api) => api,
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id_for_lookup,
                        format!("send failed: {error:#}"),
                    );
                    {
                        let next_value = format!("send failed: {error:#}");
                        status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            let scope = original_scope;
            match send_ordinary_chat_message(
                &api,
                state_store.handle(),
                &message.realm_id,
                scope,
                &message.strand_id,
                arkret_sdk::MessageAuthoringContent::Plaintext {
                    content,
                    metadata: None,
                },
                message.reply_to.as_deref(),
                local_operation_id.clone(),
            )
            .await
            {
                Ok(submitted) => {
                    state_store.write(|value| {
                        value.mark_message_retry_replacement(
                            &message.realm_id,
                            &local_id,
                            &submitted.event_id,
                        )
                    });
                    match serde_json::to_value(AcceptedChatMessageOperation {
                        event_id: &submitted.event_id,
                        kind: event_kind_str::MESSAGE_CREATE,
                        actor_id: actor.as_str(),
                        body: &message.body,
                        content: &content_for_store,
                        strand_id: &message.strand_id,
                        message_id: &retry_message_id,
                        mentions: &mention_values,
                        reply_to: message.reply_to.as_deref(),
                        status: &submitted.status,
                    }) {
                        Ok(raw_operation) => state_store.write(|value| {
                            value.append_raw_operation(
                                local_operation_id.clone(),
                                Some(message.realm_id.clone()),
                                raw_operation,
                            )
                        }),
                        Err(error) => tracing::error!(
                            %error,
                            event_id = %submitted.event_id,
                            "accepted retried chat operation could not be cached"
                        ),
                    }
                    messages.revise(|values| {
                        if let Some(found) = values.iter_mut().find(|candidate| {
                            candidate.matches_id_or_protocol(&message_id_for_lookup)
                        }) {
                            found.id = submitted.event_id.clone();
                            found.pending = submitted.status != garth::SendQueueStatus::Committed;
                            found.failed = false;
                            found.error = None;
                        }
                    });
                    if submitted.status == garth::SendQueueStatus::Committed {
                        {
                            let next_value = submitted.event_id;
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
                        let next_value = if submitted.status == garth::SendQueueStatus::Committed {
                            String::new()
                        } else {
                            "Message queued; waiting for server confirmation".to_owned()
                        };
                        status_msg.revise(|value| *value = next_value);
                    };
                }
                Err(failure) => {
                    present_retry_send_failure(
                        &mut messages,
                        &mut status_msg,
                        &message_id_for_lookup,
                        &failure,
                    );
                }
            }
        });
    }
}
