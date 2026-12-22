use super::*;

/// Prepare and recover exact attachment objects in the account's private vault.
pub(in super::super) fn upload_dropped_attachments(
    owner: glory::ui::WeakScope,
    controller: ChatController,
    base_url: String,
    api_token: String,
    scope: Option<arkret_sdk::ScopeRef>,
    files: Vec<super::super::files::AttachmentFile>,
) {
    let status = controller.compose_upload_status;
    let failed = controller.compose_upload_failed;
    let Some(scope) = scope else {
        {
            let next_value = "Attachment upload requires a verified conversation scope.".into();
            status.revise(|value| *value = next_value);
        };
        return;
    };
    let Some(session) = application_context(controller) else {
        return;
    };
    let selected_is_private = controller.channels.get_untracked().iter().any(|channel| {
        channel.strand_id == controller.selected_channel.get_untracked()
            && channel.is_private_sidecar
    });
    let is_sidecar_scope = matches!(
        &scope,
        arkret_sdk::ScopeRef::Realm { realm_id }
            if session
                .state_store
                .read(|store| store.verified_sidecar_inputs(realm_id.as_str()).is_ok())
    );
    if selected_is_private && !is_sidecar_scope {
        {
            let next_value = "Attachment upload requires a verified conversation scope.".into();
            status.revise(|value| *value = next_value);
        };
        return;
    }
    let attachments = controller.attachments;
    let generation = session.session_generation.get_untracked();
    let selected = controller.selected_channel.get_untracked().clone();
    let target_revision = controller.attachment_target_revision.get_untracked();
    let upload_revision = controller.attachment_upload_revision;
    let run = upload_revision.get_untracked().wrapping_add(1);
    {
        let next_value = run;
        upload_revision.revise(|value| *value = next_value);
    };
    let selection_revision = controller.selection_revision.get_untracked();
    let account = session.active_account.get_untracked().clone();
    let target = account.as_ref().map(|account| AttachmentUploadTarget {
        generation,
        upload_revision: run,
        selection_revision,
        target_revision,
        strand: selected.clone(),
        authority: account.authority.clone(),
        device: account.device_id.clone(),
    });
    let store = session.state_store.handle();
    failed.revise(|value| *value = false);
    super::super::super::task::dispatch(async move {
        let result = async {
            let account = account.ok_or_else(|| anyhow::anyhow!("no active attachment account"))?;
            let strand = arkret_sdk::StrandId::new(selected.clone())?;
            let target = target.as_ref().ok_or_else(|| anyhow::anyhow!("no active attachment target"))?;
            let active = || owner.upgrade().is_some() && target.is_current(&session, controller);
            anyhow::ensure!(active(), "attachment session or target changed");
            let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
            let vault = crate::outbound_store::InksonOutboundStore::open(
                &account.authority,
                crate::outbound_store::OutboundLane::Standard,
            )?;
            let api = crate::transport::auth::authed_api_ready(&base_url, api_token).await?;
            let clients = crate::transport::EndpointClients::from_http(api.sdk_http_client()?);
            anyhow::ensure!(active(), "attachment session or target changed");
            for file in files {
                anyhow::ensure!(
                    file.size() <= 64 * 1024 * 1024,
                    "attachment exceeds the 64 MiB client limit"
                );
                let input = crate::mls::send_gate::MlsSendGateInput::capture(&store, &scope);
                let gate = match crate::mls::send_gate::resolve_restorable_mls_send_gate(
                    &input,
                    &scope,
                    &account.device_id,
                )
                .await
                {
                    Err(error) if crate::attachments::attachment_genesis_pending(&error) => {
                        // Keep the file lease during epoch-zero publication. No bytes
                        // may be staged or classified as plaintext while waiting.
                        anyhow::ensure!(active(), "attachment session or target changed");
                        status.revise(|value| *value = "Waiting for attachment encryption setup.".into());
                        let gate = crate::attachments::await_attachment_send_gate(
                            &store, &scope, &account.device_id, active,
                        ).await?;
                        anyhow::ensure!(
                            matches!(&gate, crate::mls::send_gate::MlsSendGate::Encrypted(_)),
                            "attachment encryption setup changed; select the file again"
                        );
                        gate
                    }
                    other => other?,
                };
                anyhow::ensure!(active(), "attachment session or target changed");
                let salt = arkret_crypto::blob_aead::fresh_content_key_salt()?;
                let (context, checkpoint, state_tree_ref) = match gate {
                    crate::mls::send_gate::MlsSendGate::Plaintext => {
                        let private_scope = matches!(
                            &scope,
                            arkret_sdk::ScopeRef::Realm { realm_id }
                                if store.read(|s| s.verified_sidecar_inputs(realm_id.as_str()).is_ok())
                        );
                        anyhow::ensure!(!private_scope, "private attachments require MLS");
                        (None, None, None)
                    }
                    crate::mls::send_gate::MlsSendGate::Encrypted(current) => {
                        let checkpoint = crate::mls::read_durable_checkpoint(&store,&scope).await?
                            .ok_or_else(|| {
                                anyhow::anyhow!("missing durable attachment checkpoint")
                            })?;
                        anyhow::ensure!(
                            checkpoint.group_state_event_id.as_ref()
                                == Some(&current.current_mls_commit_event_ref)
                                && checkpoint.epoch == current.epoch,
                            "attachment winning state changed"
                        );
                        (
                            Some(arkret_models_crypto::AttachmentContentKeyContext {
                                effective_scope: scope.clone(),
                                genesis_event_ref: current.genesis_event_ref,
                                epoch: current.epoch,
                                scheme: arkret_crypto::blob_aead::SCHEME_STREAM.into(),
                                encryption_algorithm: arkret_crypto::blob_aead::ALG_STREAM_XCHACHA
                                    .into(),
                                content_key_salt: salt.clone(),
                                producer: store.read(|s| crate::mls::runtime::current_local_content_endpoint(
                                    s,crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
                                    &account.authority,&account.device_id,&scope,
                                )).map_err(|e| anyhow::anyhow!(e.user_message()))?,
                            }),
                            Some(checkpoint),
                            Some(current.public_tree_ref),
                        )
                    }
                };
                let suite = arkret_sdk::DigestSuite::Sha256;
                anyhow::ensure!(active(), "attachment target changed");
                fence.check_session_identity()?;
                let object = vault
                    .freeze_attachment(crate::attachments::AttachmentObject {
                        id: salt.as_str().to_owned(),
                        authority: account.authority.clone(),
                        device_id: account.device_id.clone(),
                        scope: scope.clone(),
                        strand_id: strand.clone(),
                        filename: file.name(),
                        long_text: false,
                        input_size: file.size(), input_digest: None, text_prefix: None, line_count: None,
                        media_type: file
                            .content_type()
                            .unwrap_or_else(|| "application/octet-stream".into())
                            .split(';')
                            .next()
                            .unwrap_or("application/octet-stream")
                            .trim()
                            .to_ascii_lowercase(),
                        salt,
                        digest_suite: suite,
                        context,
                        checkpoint,
                        state_tree_ref,
                        prepared: None,
                        uploaded: false,
                        submitted_operation: None,
                    })
                    .await?;
                let chunks = crate::state::current_index::AttachmentChunkStore::open(store.read(|s|s.current_index_location()), &account.authority, &account.device_id, &object.id).await?;
                let digest = crate::attachments::file_to_parts(&chunks, &file, suite, active).await?;
                fence.check_session_identity()?;
                anyhow::ensure!(active(), "attachment target changed");
                vault.freeze_attachment_input(&object.id, digest).await?;
            }
            for mut object in vault
                .attachment_objects(&account.device_id, &scope, &strand)
                .await?
            {
                if object.long_text {
                    continue;
                }
                anyhow::ensure!(active(), "attachment session or target changed");
                let chunks = crate::state::current_index::AttachmentChunkStore::open(store.read(|s|s.current_index_location()), &account.authority, &account.device_id, &object.id).await?;
                if !attachments.get_untracked().iter().any(|a|a.id == object.id) {
                    attachments.revise(|value| value.push(crate::attachments::DraftAttachment {id: object.id.clone(), scope: scope.clone(),
                        content: object.prepared.as_ref().map(|p|p.content.clone()).unwrap_or_else(||arkret_sdk::ContentBlock::new(arkret_sdk::ContentBlockKind::File, object.filename.clone())), pending: !object.uploaded}));
                }
                if object.prepared.is_none() {
                    let prepared = object.prepare(&chunks,Some(&api)).await?;
                    object = vault
                        .freeze_prepared_attachment(&object.id, prepared)
                        .await?;
                    chunks.clear("input").await?;
                }
                if !object.uploaded {
                    fence.check_session_identity()?;
                    anyhow::ensure!(active(), "attachment session or target changed");
                    let gate = crate::attachments::await_attachment_send_gate(&store, &scope, &account.device_id, active).await?;
                    match (&object.context, gate) {
                        (None, crate::mls::send_gate::MlsSendGate::Plaintext) => {},
                        (Some(context), crate::mls::send_gate::MlsSendGate::Encrypted(current)) if context.genesis_event_ref == current.genesis_event_ref => {},
                        _ => anyhow::bail!("attachment classification or Genesis changed; remove it and select the file again"),
                    }
                    anyhow::ensure!(active(), "attachment target changed");
                    crate::attachments::with_target_fence(clients.blob().upload_attachment_object(&object, chunks), active).await?;
                    vault.mark_attachment_uploaded(&object.id).await?;
                }
                fence.check_session_identity()?;
                anyhow::ensure!(active(), "attachment session or target changed");
                let prepared_content=object.prepared.clone().ok_or_else(||anyhow::anyhow!("missing attachment descriptor"))?.content;
                attachments.revise(|values| {if let Some(draft)=values.iter_mut().find(|a|a.id == object.id){
                    draft.pending = false;
                    draft.content = prepared_content;
                }});

            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if owner.upgrade().is_none()
            || session.session_generation.get_untracked() != generation
            || upload_revision.get_untracked() != run
            || controller.selected_channel.get_untracked() != selected
            || controller.selection_revision.get_untracked() != selection_revision
        {
            if let Some(target) = &target {
                target.mark_interrupted(&session, controller);
            }
            #[cfg(any(
                feature = "spec-conformance",
                all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test")
            ))]
            tracing::warn!(
                phase = "attachment_upload_stale",
                "stale attachment upload continuation discarded"
            );
            return;
        }
        if controller.attachment_target_revision.get_untracked() != target_revision {
            {
                let next_value = "Attachment upload: attachment session or target changed".into();
                status.revise(|value| *value = next_value);
            };
            return;
        }
        match result {
            Ok(()) => {
                let count = attachments.get_untracked().len();
                let next_value = if count == 0 {
                    String::new()
                } else {
                    format!("{count} attachment(s) ready")
                };
                status.revise(|value| *value = next_value);
            }
            Err(e) => {
                failed.revise(|value| *value = true);
                let next_value = format!("Attachment upload: {e:#}");
                status.revise(|value| *value = next_value);
            }
        }
    });
}

/// Cancel the selected durable draft object and revoke its local parts.
pub(in super::super) fn discard_draft_attachment(controller: ChatController, id: String) {
    let revision = controller.attachment_target_revision;
    let next = revision.get_untracked().wrapping_add(1);
    {
        let next_value = next;
        revision.revise(|value| *value = next_value);
    };
    let Some(session) = application_context(controller) else {
        return;
    };
    let account = session.active_account.get_untracked().clone();
    let generation = session.session_generation.get_untracked();
    let attachments = controller.attachments;
    let status = controller.compose_upload_status;
    let store = session.state_store.handle();
    super::super::super::task::dispatch(async move {
        let result = async {
            let account = account.ok_or_else(|| anyhow::anyhow!("no active attachment account"))?;
            let vault = crate::outbound_store::InksonOutboundStore::open(
                &account.authority,
                crate::outbound_store::OutboundLane::Standard,
            )?;
            vault.discard_attachment(&id, &account.device_id).await?;
            let chunks = crate::state::current_index::AttachmentChunkStore::open(
                store.read(|s| s.current_index_location()),
                &account.authority,
                &account.device_id,
                &id,
            )
            .await?;
            chunks.clear("input").await?;
            chunks.clear("ciphertext").await?;
            if session.session_generation.get_untracked() == generation {
                attachments.revise(|value| value.retain(|a| a.id != id));
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(e) = result {
            {
                let next_value = format!("Attachment removal: {e:#}");
                status.revise(|value| *value = next_value);
            };
        }
    });
}
