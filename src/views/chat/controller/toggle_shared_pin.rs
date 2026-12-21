use super::*;

impl ChatController {
    pub fn toggle_shared_pin(
        self,
        context: ChatCommandContext,
        realm_id: String,
        strand_id: String,
        target_ref: String,
    ) {
        let pin_scope = shared_pin_scope_for_message(&realm_id, &strand_id);
        let Some(store) = self.command_store() else {
            return;
        };
        let Some(pins) =
            store.read(|store| shared_message_pins_from_current(store, &realm_id, &pin_scope))
        else {
            self.status_msg
                .revise(|value| *value = crate::i18n::tr("message.shared_pins_syncing"));
            return;
        };
        let existing = pins.into_iter().find(|pin| pin.target_ref == target_ref);
        let removing = existing.is_some();
        let rank = existing
            .as_ref()
            .map(|pin| pin.rank.clone())
            .unwrap_or_else(next_shared_pin_rank);
        let operation = if removing {
            shared_message_pin_remove_operation(
                &realm_id,
                context.principal_id.as_str(),
                &pin_scope,
                &target_ref,
            )
        } else {
            shared_message_pin_add_operation(
                &realm_id,
                context.principal_id.as_str(),
                &pin_scope,
                &target_ref,
                &rank,
                None,
                context.selected_channel_security_encrypted,
            )
        };
        let operation = match operation {
            Ok(operation) => operation,
            Err(error) => {
                {
                    let next_value = format!("Shared pin failed: {error:#}");
                    self.status_msg.revise(|value| *value = next_value);
                };
                {
                    let next_value = None;
                    self.message_context_menu
                        .revise(|value| *value = next_value);
                };
                return;
            }
        };
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
        {
            let next_value = if removing {
                crate::i18n::tr("message.shared_unpin_pending")
            } else {
                crate::i18n::tr("message.shared_pin_pending")
            };
            self.status_msg.revise(|value| *value = next_value);
        };

        let base_url = context.base_url;
        let api_token = context.token.get();
        let wait_for = None;
        let frontier_state = context.frontier_state;
        let status_msg = self.status_msg;
        super::super::task::dispatch(async move {
            let result = match authed_api_with_sync(&base_url, api_token, wait_for) {
                Ok(api) => match api.event_submitter() {
                    Ok(submitter) => submitter.submit_sdk_event(&operation).await,
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            };
            match result {
                Ok(submitted) => {
                    {
                        let next_value = submitted.event_id;
                        frontier_state.revise(|value| *value = next_value);
                    };
                    {
                        let next_value = if removing {
                            crate::i18n::tr("message.shared_unpinned")
                        } else {
                            crate::i18n::tr("message.shared_pinned")
                        };
                        status_msg.revise(|value| *value = next_value);
                    };
                }
                Err(error) => {
                    {
                        let next_value = format!(
                            "Shared pin failed: {}",
                            crate::api_error::display_user_facing(&error)
                        );
                        status_msg.revise(|value| *value = next_value);
                    };
                }
            }
        });
    }

    pub fn add_reaction(self, context: ChatCommandContext, target_ref: String, emoji: String) {
        let target = match arkret_sdk::MessageId::new(target_ref) {
            Ok(target) => target,
            Err(error) => {
                self.status_msg.revise(|value| {
                    *value =
                        format!("Reaction skipped: invalid reaction target Message id: {error}");
                });
                return;
            }
        };
        let Some(state_store) = self.command_store() else {
            return;
        };
        {
            let next_value = None;
            self.reaction_picker.revise(|value| *value = next_value);
        };
        let base_url = context.base_url;
        let api_token = context.token.get();
        let wait_for = None;
        let status_msg = self.status_msg;
        super::super::task::dispatch(async move {
            let result =
                with_authed_api_with_sync(&base_url, api_token, wait_for, |api| async move {
                    let Some(operation) = build_chat_reaction_add_operation(
                        &api,
                        state_store.clone(),
                        &context.selected_realm_id,
                        &context.authority,
                        context.principal_id.as_str(),
                        &context.device_id,
                        &target,
                        &emoji,
                        context.selected_channel_security_encrypted,
                    )
                    .await?
                    else {
                        anyhow::bail!("reaction is waiting for its accepted content state");
                    };
                    api.event_submitter()?
                        .with_authority(context.authority)
                        .with_state_store(state_store.handle())
                        .submit_sdk_event(&operation)
                        .await
                })
                .await;
            if let Err(error) = result {
                {
                    let next_value = format!("Reaction failed: {}", error.display());
                    status_msg.revise(|value| *value = next_value);
                };
            }
        });
    }

    pub fn revise_message(
        self,
        context: ChatCommandContext,
        message_id: String,
        target_ref: String,
        content: String,
    ) {
        if content.trim().is_empty() {
            {
                let next_value = "Edit skipped: body is empty".to_owned();
                self.status_msg.revise(|value| *value = next_value);
            };
            {
                let next_value = None;
                self.editing_message.revise(|value| *value = next_value);
            };
            return;
        }
        if self
            .messages
            .get_untracked()
            .iter()
            .any(|message| message.id == message_id && message.pending)
        {
            {
                let next_value =
                    "Wait for the current message write to settle before editing again".to_owned();
                self.status_msg.revise(|value| *value = next_value);
            };
            {
                let next_value = None;
                self.editing_message.revise(|value| *value = next_value);
            };
            return;
        }
        let Some(creation_context) = self
            .messages
            .get_untracked()
            .iter()
            .find(|message| {
                message.id == message_id
                    && !message.redacted
                    && message.realm_id == context.selected_realm_id
            })
            .and_then(|message| {
                Some(arkret_wire::MessageCreationContext {
                    strand_id: arkret_sdk::StrandId::new(message.strand_id.clone()).ok()?,
                    created_by: message.actor_id.clone()?,
                    created_at: message.created_at?,
                })
            })
        else {
            self.status_msg
                .revise(|value| *value = "Original message context unavailable".to_owned());
            return;
        };
        self.messages.revise(|values| {
            if let Some(message) = values.iter_mut().find(|message| message.id == message_id) {
                message.revisions.push(message.body.clone());
                message.body = content.clone();
                // Render the pending revision from its draft. The previous
                // committed block still contains the old body and formatting.
                message.protocol_content = None;
                message.content_format = Some(arkret_sdk::TextFormat::Markdown);
                message.edited = true;
                message.pending = true;
                message.failed = false;
                message.error = None;
            }
        });
        {
            let next_value = None;
            self.editing_message.revise(|value| *value = next_value);
        };
        let base_url = context.base_url;
        let realm_id = context.selected_realm_id;
        let actor = context.principal_id;
        let api_token = context.token.get();
        let wait_for = None;
        let mut messages = self.messages;
        let status_msg = self.status_msg;
        // Closing the edit composer unmounts its Save Button. Keep the
        // accepted-result handler with the controller that owns the message.
        super::super::task::dispatch(async move {
            let result = match chat_content_block_for_body_with_upload(
                &base_url,
                api_token.clone(),
                wait_for.clone(),
                &realm_id,
                &content,
            )
            .await
            {
                Ok(content_block) => match chat_message_revise_operation_with_content(
                    &realm_id,
                    actor.as_str(),
                    &target_ref,
                    creation_context,
                    content_block,
                ) {
                    Ok(operation) => match authed_api_with_sync(&base_url, api_token, wait_for) {
                        Ok(api) => match api.event_submitter() {
                            Ok(submitter) => submitter.submit_sdk_event(&operation).await,
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error),
                    },
                    Err(error) => {
                        mark_message_command_failed(
                            &mut messages,
                            &message_id,
                            format!(
                                "Message update failed: {}",
                                crate::api_error::display_user_facing(&error)
                            ),
                        );
                        {
                            let next_value = format!(
                                "Message update failed: {}",
                                crate::api_error::display_user_facing(&error)
                            );
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                },
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id,
                        format!(
                            "Message update failed: {}",
                            crate::api_error::display_user_facing(&error)
                        ),
                    );
                    {
                        let next_value = format!(
                            "Message update failed: {}",
                            crate::api_error::display_user_facing(&error)
                        );
                        status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            match result {
                Ok(response) => {
                    messages.revise(|values| {
                        if let Ok(event_id) = arkret_sdk::EventId::new(response.event_id.clone())
                            && let Some(message) =
                                values.iter_mut().find(|message| message.id == message_id)
                        {
                            message.revision_source = Some(event_id.event_digest());
                        }
                    });
                    mark_message_command_succeeded(&mut messages, &message_id);
                    {
                        let next_value = "Message updated".to_owned();
                        status_msg.revise(|value| *value = next_value);
                    };
                }
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id,
                        format!(
                            "Message update failed: {}",
                            crate::api_error::display_user_facing(&error)
                        ),
                    );
                    {
                        let next_value = format!(
                            "Message update failed: {}",
                            crate::api_error::display_user_facing(&error)
                        );
                        status_msg.revise(|value| *value = next_value);
                    };
                }
            }
        });
    }

    pub fn redact_message(self, context: ChatCommandContext, message: ChatMessage) {
        let message_id = message.id.clone();
        let target_ref = message.mutation_target_ref().to_owned();
        self.messages.revise(|values| {
            if let Some(found) = values
                .iter_mut()
                .find(|candidate| candidate.id == message_id)
            {
                found.redacted = true;
                found.body.clear();
                found.content_format = None;
                found.pending = true;
                found.failed = false;
                found.error = None;
            }
        });
        {
            let next_value = None;
            self.redact_confirm.revise(|value| *value = next_value);
        };
        let base_url = context.base_url;
        let realm_id = context.selected_realm_id;
        let actor = context.principal_id;
        let api_token = context.token.get();
        let wait_for = None;
        let frontier_state = context.frontier_state;
        let Some(state_store) = self.command_store() else {
            return;
        };
        let mut messages = self.messages;
        let status_msg = self.status_msg;
        super::super::task::dispatch(async move {
            let operation = match chat_message_redact_operation(
                &realm_id,
                actor.as_str(),
                &target_ref,
                "user requested tombstone",
            ) {
                Ok(operation) => operation,
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id,
                        format!("Message removal failed: {error:#}"),
                    );
                    {
                        let next_value = format!("Message removal failed: {error:#}");
                        status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            let result = match authed_api_with_sync(&base_url, api_token, wait_for) {
                Ok(api) => match api.event_submitter() {
                    Ok(submitter) => submitter.submit_sdk_event(&operation).await,
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            };
            match result {
                Ok(submitted) => {
                    // Keep the create record and append the canonical lifecycle
                    // control. Replacing the create with an unsigned synthetic
                    // tombstone made the strict projector drop the only row.
                    // The submitted operation itself contains the target and
                    // is folded immediately; the realm stream later upserts the
                    // same event id with its server-signed envelope.
                    if let Ok(payload) = serde_json::to_value(operation.intent()) {
                        state_store.write(|value| {
                            value.upsert_raw_operation(
                                submitted.event_id.clone(),
                                Some(realm_id),
                                payload,
                            )
                        });
                    }
                    {
                        let next_value = submitted.event_id;
                        frontier_state.revise(|value| *value = next_value);
                    };
                    mark_message_command_succeeded(&mut messages, &message_id);
                    {
                        let next_value = "Message removed".to_owned();
                        status_msg.revise(|value| *value = next_value);
                    };
                }
                Err(error) => {
                    mark_message_command_failed(
                        &mut messages,
                        &message_id,
                        format!(
                            "Message removal failed: {}",
                            crate::api_error::display_user_facing(&error)
                        ),
                    );
                    {
                        let next_value = format!(
                            "Message removal failed: {}",
                            crate::api_error::display_user_facing(&error)
                        );
                        status_msg.revise(|value| *value = next_value);
                    };
                }
            }
        });
    }
}
