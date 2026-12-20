use super::*;

pub(in super::super) fn send_encrypted_message(
    controller: ChatController,
    frontier_state: Cage<String>,
    request: EncryptedSendRequest,
) {
    let messages = controller.messages;
    let status_msg = controller.status_msg;
    let chat_draft = controller.draft;
    let attachment_drafts = controller.attachments.get_untracked().clone();
    let selection_revision = controller.selection_revision.get_untracked();
    let selected = controller.selected_channel.get_untracked().clone();
    let mut pending_draft =
        PendingComposerDraft::new(controller, &request.message_id, &request.body);
    let Some(session) = application_context(controller) else {
        return;
    };
    let session_generation = session.session_generation.get_untracked();
    let state_store = session.state_store.clone();
    let EncryptedSendRequest {
        base_url: base,
        api_token,
        wait_for,
        realm_id: realm,

        strand_id,
        actor,
        authority: authority_for_sidecar,
        device_id: did,
        message_id,
        body,
        reply_to,
        mentions,
        shared_agent_targets,
        backup_trigger_signal,
    } = request;
    // Encryption changes the transport, not the local public-update policy.
    // Refuse before content preparation can upload text or author an Event.
    if let Some(error) = public_update_policy_error(&body) {
        fail_optimistic_chat_send(
            messages,
            chat_draft,
            status_msg,
            &message_id,
            &body,
            format!("Send blocked: {error}"),
        );
        return;
    }
    let device_for_cache = did.clone();
    let base_for_backup_trigger = base.clone();
    let token_for_backup_trigger = api_token.clone();
    let actor_for_backup_trigger = actor.clone();
    super::super::super::task::dispatch(async move {
        messages.revise(|values| {
            if let Some(found) = values
                .iter_mut()
                .find(|candidate| candidate.id == message_id)
            {
                found.mentions = mentions.clone();
            }
        });
        if let Err(error) = crate::transport::agent_interaction::require_public_targets(
            &base,
            api_token.clone(),
            &realm,
            shared_agent_targets.clone(),
        )
        .await
        {
            fail_optimistic_chat_send(
                messages,
                chat_draft,
                status_msg,
                &message_id,
                &body,
                format!("Send blocked: {error:#}"),
            );
            return;
        }
        // Encrypt the canonical Content Block JSON with
        // its structured mention nodes. The UI-only
        // `@me` alias has already resolved to the real
        // controller handle before this content enters
        // MLS ciphertext.
        let actor_mentions = mentions
            .iter()
            .filter_map(|mention| mention.as_mention().cloned())
            .collect::<Vec<_>>();
        let audience_mentions = mentions
            .iter()
            .filter_map(|mention| mention.as_audience_mention().cloned())
            .collect::<Vec<_>>();
        let scope = match arkret_sdk::RealmId::new(realm.clone())
            .map(|realm_id| arkret_sdk::ScopeRef::Realm { realm_id })
        {
            Ok(scope) => scope,
            Err(e) => {
                {
                    let next_value = e.to_string();
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let content_api = match authed_api_with_sync(&base, api_token.clone(), wait_for.clone()) {
            Ok(api) => api,
            Err(e) => {
                {
                    let next_value = e.to_string();
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        let target_active = || {
            controller.selection_revision.get_untracked() == selection_revision
                && controller.selected_channel.get_untracked() == selected
                && session.session_generation.get_untracked() == session_generation
        };
        let mut secure_content_block = match crate::attachments::with_target_fence(
            crate::attachments::private_message_body(
                &content_api,
                state_store.handle(),
                &authority_for_sidecar,
                &did,
                &scope,
                &strand_id,
                &message_id,
                &body,
            ),
            target_active,
        )
        .await
        {
            Ok(content) => content,
            Err(e) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    format!("Send Secure: {e:#}"),
                );
                return;
            }
        };
        secure_content_block = match crate::attachments::compose_draft_attachments(
            secure_content_block,
            &attachment_drafts,
            &scope,
        ) {
            Ok(content) => content,
            Err(e) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    e.to_string(),
                );
                return;
            }
        };
        if !actor_mentions.is_empty() {
            secure_content_block = match secure_content_block.with_mentions(actor_mentions) {
                Ok(content) => content,
                Err(err) => {
                    fail_optimistic_chat_send(
                        messages,
                        chat_draft,
                        status_msg,
                        &message_id,
                        &body,
                        format!("Send Secure could not encode mentions: {err}"),
                    );
                    return;
                }
            };
        }
        if !audience_mentions.is_empty() {
            secure_content_block =
                match secure_content_block.with_audience_mentions(audience_mentions) {
                    Ok(content) => content,
                    Err(err) => {
                        fail_optimistic_chat_send(
                            messages,
                            chat_draft,
                            status_msg,
                            &message_id,
                            &body,
                            format!("Send Secure could not encode audience mentions: {err}"),
                        );
                        return;
                    }
                };
        }
        let secure_content_value = match sdk_payload_value(
            secure_content_block.to_value(),
            "chat encrypted content block serialize",
        ) {
            Ok(value) => value,
            Err(err) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    format!("Send Secure could not encode message content: {err:#}"),
                );
                return;
            }
        };
        let secure_content_bytes = match serde_json::to_vec(&secure_content_value) {
            Ok(bytes) => bytes,
            Err(err) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    format!("Send Secure could not encode message content: {err}"),
                );
                return;
            }
        };
        let content_for_sidecar = match String::from_utf8(secure_content_bytes.clone()) {
            Ok(content) => content,
            Err(err) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    format!("Send Secure could not preserve message content: {err}"),
                );
                return;
            }
        };
        let api = match authed_api_with_sync(&base, api_token.clone(), wait_for) {
            Ok(api) => api,
            Err(error) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    format!("Send Secure failed: {error}"),
                );
                return;
            }
        };
        // Shared MLS core: encrypt → forced ak.mls.commit
        // envelope (governance / prev→post epoch /
        // Security Frontier) → spec
        // `ak.schema.encrypted_envelope.v1` wrap →
        // `ak.schema.encrypted_envelopeis mirrors the
        // shared secure send builder.
        let secure_build = match crate::views::secure_send::build_secure_send(
            &api,
            &state_store.handle(),
            &realm,
            &authority_for_sidecar,
            &actor,
            &did,
            &strand_id,
            &message_id,
            reply_to.as_deref(),
            &secure_content_bytes,
            None,
            None,
        )
        .await
        {
            Ok(build) => build,
            Err(message) => {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id,
                    &body,
                    message,
                );
                return;
            }
        };
        let realm_for_record = realm.clone();
        let device_for_sidecar_backup = did.clone();
        // X9: capture identifiers needed by the
        // encrypted Ok(resp) arm to (A) clear the
        // optimistic bubble's `pending` flag and (B)
        // persist the message plaintext into the
        // author-owned sidecar so reload / a new
        // device can render the author's own
        // (otherwise undecryptable) messages.
        let message_id_for_lookup = message_id.clone();
        // X10.6: also persisted into the raw_operation
        // record below so the tab-switch / reload
        // rebuild can reconstruct the sidecar key.
        // Used as the fallback when the accepted event
        // id cannot derive a protocol message id.
        let message_id_for_record = message_id.clone();
        let actor_for_record = actor.clone();
        // The synced event carries this exact strand_id
        // string (the payload was built with
        // `strand_id_value(&strand_id)`, which wraps it
        // verbatim), so the read-side sidecar lookup
        // keyed on the event's `strand_id` matches.
        let strand_id_for_sidecar = strand_id.clone();
        let strand_id_for_record = strand_id.clone();
        let content_for_sidecar = content_for_sidecar.clone();
        // P2: recoverable draft — if the encrypted send
        // fails we restore the composer text instead of
        // losing it.
        let body_for_restore = body.clone();
        let message_id_for_failure = message_id.clone();
        // Capture the message op id BEFORE the build is
        // moved into the shared submitter — the encrypted
        // raw_operation record (X10.6 sidecar re-key) is
        // keyed on it.
        let msg_local_op_id = secure_build.message_local_operation_id.to_string();
        super::super::super::task::dispatch(async move {
            if let Err(error) = crate::transport::agent_interaction::require_public_targets(
                &base,
                api_token,
                &realm_for_record,
                shared_agent_targets,
            )
            .await
            {
                fail_optimistic_chat_send(
                    messages,
                    chat_draft,
                    status_msg,
                    &message_id_for_failure,
                    &body_for_restore,
                    format!("Send blocked: {error:#}"),
                );
                return;
            }
            // Shared submit: forced ak.mls.commit first
            // (persist-on-accept snapshot + §7.10 backup
            // schedule + move record), then the encrypted
            // ak.message.create.
            let outcome = crate::views::secure_send::submit_secure_send(
                session.clone(),
                &api,
                &state_store.handle(),
                secure_build,
                &realm_for_record,
            )
            .await;
            let resp = match outcome {
                crate::views::secure_send::SecureSendOutcome::Sent { event_id, status } => {
                    (event_id, status)
                }
                crate::views::secure_send::SecureSendOutcome::MessageFailed { message } => {
                    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                    tracing::warn!(error = %message, "encrypted message send failed");
                    // P2: reconcile the optimistic bubble so
                    // it doesn't spin forever, and keep the
                    // draft recoverable.
                    fail_optimistic_chat_send(
                        messages,
                        chat_draft,
                        status_msg,
                        &message_id_for_failure,
                        &body_for_restore,
                        message,
                    );
                    return;
                }
                crate::views::secure_send::SecureSendOutcome::MessageAuthoringFailed {
                    failure,
                } => {
                    pending_draft.record_failure(&failure);
                    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                    tracing::warn!(error = %failure, "encrypted message authoring failed");
                    present_chat_send_failure(
                        messages,
                        status_msg,
                        chat_draft,
                        &message_id_for_failure,
                        &body_for_restore,
                        &failure,
                    );
                    return;
                }
            };
            let (resp_event_id, resp_status) = resp;
            pending_draft.record_send_status(resp_status);
            // The read-side projection derives the
            // protocol message id from the accepted
            // event id
            // (`MessageId::from_event_id`), so the
            // author sidecar and the raw-op record
            // must key on that same derived id.
            // Keying on the pre-submit local id
            // orphaned the plaintext and left the
            // author's own message undecryptable on
            // echo / reload.
            let protocol_message_id = arkret_sdk::EventId::new(resp_event_id.clone())
                .ok()
                .map(|event_id| {
                    arkret_sdk::MessageId::from_event_id(&event_id)
                        .as_str()
                        .to_owned()
                })
                .unwrap_or_else(|| message_id_for_record.clone());
            // Acceptance belongs to the original account and device even when
            // the UI session was replaced while submission awaited the Station.
            if session.session_generation.get_untracked() != session_generation
                || !session
                    .active_account
                    .get_untracked()
                    .as_ref()
                    .is_some_and(|account| {
                        account.authority == authority_for_sidecar
                            && account.device_id == device_for_cache
                    })
                || state_store.read(|value| value.active_authority()).as_ref()
                    != Some(&authority_for_sidecar)
            {
                return;
            }
            {
                state_store.write(|store| {
                    // X10.6: persist the message identity
                    // (message_id + strand_id + actor), NOT the
                    // plaintext body, into the raw_operation
                    // record so the tab-switch / reload rebuild
                    // can reconstruct the sidecar key
                    // `message:{message_id}` under `strand_id`.
                    // `message_id` is the protocol id derived
                    // from the accepted event id, matching the
                    // read-side projection
                    // (`message_protocol_message_id_from_candidates`
                    // derives from `event_id` first).
                    // The body lives only in the account-private
                    // `mls_private_plaintext` sidecar saved just
                    // below. `encrypted_content` marks the row as
                    // E2EE for readers with no sidecar (another
                    // device / member).
                    store.append_raw_operation(
                        msg_local_op_id.clone(),
                        Some(realm_for_record.clone()),
                        json!({
                            "event_id": resp_event_id.clone(),
                            "kind": event_kind_str::MESSAGE_CREATE,
                            "actor_id": actor_for_record.clone(),
                            "strand_id": strand_id_for_record.clone(),
                            "message_id": protocol_message_id.clone(),
                            "encrypted_content": true,
                            "status": resp_status,
                        }),
                    );
                    // Keep a protected local presentation cache. Historical
                    // reads authenticate the original ciphertext and retained
                    // epoch root; this cache is never uploaded for recovery.
                    store.save_private_plaintext(
                        &realm_for_record,
                        &strand_id_for_sidecar,
                        &format!("message:{protocol_message_id}"),
                        &content_for_sidecar,
                    );
                });
            }
            // The optimistic row is allowed to settle
            // only after both durable stores contain
            // the accepted message identity and the
            // author-owned plaintext. A hard reload
            // immediately after the UI reports success
            // must not race either IndexedDB write.
            let durable_result: anyhow::Result<()> = async {
                let account_barrier = state_store.read(|value| value.begin_durable_flush())?;
                super::super::super::persist_chat_cache_after_account_barrier(
                    state_store.clone(),
                    &authority_for_sidecar,
                    account_barrier.wait(),
                    || {
                        session.session_generation.get_untracked() == session_generation
                            && session.active_account.get_untracked().as_ref().is_some_and(
                                |account| {
                                    account.authority == authority_for_sidecar
                                        && account.device_id == device_for_cache
                                },
                            )
                    },
                    crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
                )
                .await
            }
            .await;
            if let Err(error) = durable_result {
                let message = format!(
                    "Encrypted message was accepted, but local recovery state could not be persisted: {error}"
                );
                messages.revise(|values| {
                    if let Some(found) = values
                        .iter_mut()
                        .find(|candidate| candidate.matches_id_or_protocol(&message_id_for_lookup))
                    {
                        found.pending = false;
                        found.failed = true;
                        found.error = Some(message.clone());
                    }
                });
                {
                    let next_value = message;
                    status_msg.revise(|value| *value = next_value);
                };
                return;
            }
            // BUG A (X9): clear the optimistic bubble's
            // `pending` spinner now that the server accepted
            // the encrypted message (mirrors the plaintext
            // path). Reconcile the local id to the server
            // event_id so the synced copy dedups against this
            // echo.
            messages.revise(|values| {
                if let Some(found) = values
                    .iter_mut()
                    .find(|candidate| candidate.matches_id_or_protocol(&message_id_for_lookup))
                {
                    found.id = resp_event_id.clone();
                    found.protocol_message_id = Some(protocol_message_id.clone());
                    found.pending = resp_status != garth::SendQueueStatus::Committed;
                    found.failed = false;
                    found.error = None;
                }
            });
            if resp_status == garth::SendQueueStatus::Committed {
                {
                    let next_value = resp_event_id.clone();
                    frontier_state.revise(|value| *value = next_value);
                };
            }
            {
                let next_value = if resp_status == garth::SendQueueStatus::Committed {
                    String::new()
                } else {
                    "Encrypted message queued; waiting for server confirmation".to_owned()
                };
                status_msg.revise(|value| *value = next_value);
            };

            // X11.2 — first-write trigger. After this
            // encrypted send landed, auto-back up the
            // account secret when possible; otherwise
            // fall back to the prompt. Best-effort.
            if let Some(signal) = backup_trigger_signal {
                crate::components::maybe_auto_backup_mls_after_encrypted_write(
                    session.clone(),
                    base_for_backup_trigger.clone(),
                    token_for_backup_trigger.clone(),
                    authority_for_sidecar.clone(),
                    actor_for_backup_trigger.clone(),
                    device_for_sidecar_backup.to_string(),
                    state_store.handle(),
                    signal,
                )
                .await;
            }

            // Audit RYW receipts are issued by the Events API
            // node, witness, or bound audit service after an
            // accepted audit access/release Event. An end-user
            // client MUST NOT manufacture one after an ordinary
            // message send, including inside a Direct Conversation.
        });
    });
}

pub(super) fn application_context(
    controller: ChatController,
) -> Option<Rc<crate::presentation::InksonContext>> {
    let context = crate::presentation::current_context();
    if context.is_none() {
        let _ = controller
            .status_msg
            .try_revise(|value| *value = "The application session is unavailable.".into());
    }
    context
}
