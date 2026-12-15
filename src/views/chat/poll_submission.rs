use arkret_models_collaboration::events_payloads::poll::{
    PollCloseContentKind, PollClosePayload, PollClosePlaintext,
};

use super::*;

/// Polls use the same content protection and accepted identity as any Message.
#[derive(Clone)]
pub(super) struct PollSubmissionContext {
    pub authority: arkret_sdk::AccountId,
    pub device_id: arkret_sdk::DeviceId,
}

pub(super) async fn submit_poll_close(
    api: &TransportClient,
    store: crate::presentation::SharedStateStore,
    context: &PollSubmissionContext,
    scope: arkret_sdk::ScopeRef,
    strand_id: arkret_sdk::StrandId,
    poll_ref: arkret_sdk::MessageId,
) -> anyhow::Result<()> {
    let store = store.handle();
    anyhow::ensure!(
        store.read(|state| state.active_authority().as_ref() == Some(&context.authority)),
        "poll authoring account changed"
    );
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let input = crate::mls::send_gate::MlsSendGateInput::capture(&store, &scope);
    let gate =
        crate::mls::send_gate::resolve_restorable_mls_send_gate(&input, &scope, &context.device_id)
            .await?;
    let actor = arkret_sdk::ActorId::account(context.authority.clone());
    let operation = match gate {
        crate::mls::send_gate::MlsSendGate::Plaintext => {
            crate::operation::TypedOperationBuilder::new_for_actor::<
                arkret_sdk::event_spec::PollClose,
            >(
                scope,
                actor,
                PollClosePayload::Plaintext {
                    strand_id,
                    poll_ref,
                },
            )
            .build_sdk_event("inkson")?
        }
        crate::mls::send_gate::MlsSendGate::Encrypted(_) => {
            let draft = arkret_sdk::EventContentDraft::<arkret_sdk::event_spec::PollClose>::new(
                scope.clone(),
                actor,
                crate::clock::now_utc_millis(),
            )?;
            let prepared = api
                .event_submitter()?
                .with_authority(context.authority.clone())
                .with_state_store(store.clone())
                .prepare_content_intent(draft.intent())
                .await?;
            let draft = draft.with_prepared_outer(prepared)?;
            let bytes = arkret_sdk::canonical::canonical_json_bytes(&PollClosePlaintext {
                kind: PollCloseContentKind::Close,
                poll_ref,
            })?;
            let content_type = arkret_sdk::POLL_CLOSE_MLS_CONTENT_TYPE;
            let material = crate::mls::content_roots::prepare_material(
                api,
                &store,
                draft.intent(),
                "/payload/encrypted_content",
                content_type,
                &bytes,
            )
            .await?;
            let encryption = crate::views::secure_send::run_local_mls_encrypt_for_event(
                &store,
                scope.require_realm_id()?.as_str(),
                &context.authority,
                &context.device_id,
                content_type,
                arkret_sdk::EventKind::PollClose.as_str(),
                &bytes,
                None,
                None,
                None,
                scope.realm_id().filter(|id| {
                    store.read(|state| state.verified_sidecar_inputs(id.as_str()).is_ok())
                }),
                material,
                None,
            )
            .map_err(|error| anyhow::anyhow!("{}", error.user_message()))?;
            let encrypted_content =
                arkret_sdk::mls::encrypted_envelope_from_payload(&encryption.content)?;
            let intent = draft.install_payload(PollClosePayload::Encrypted {
                strand_id,
                encrypted_content: Box::new(encrypted_content),
            })?;
            store
                .read(|state| state.begin_durable_flush())?
                .wait()
                .await?;
            crate::operation::LocalOperation::new(intent)
        }
    };
    fence.check_session_identity()?;
    api.event_submitter()?.submit_sdk_event(&operation).await?;
    Ok(())
}

/// Replacement declarations are derived only from the verified SDK projection.
pub(super) fn verified_poll_response_heads(
    card: &crate::messaging::polls::PollCard,
    poll_ref: &arkret_sdk::MessageId,
    actor: &arkret_sdk::ActorId,
) -> anyhow::Result<Vec<arkret_sdk::PollResponseHead>> {
    anyhow::ensure!(
        card.poll_ref.as_ref() == Some(poll_ref),
        "poll is not an accepted message"
    );
    anyhow::ensure!(
        !card.provisional,
        "poll stream prefix or decrypted inputs are incomplete"
    );
    anyhow::ensure!(
        !card.closed && !card.time_expired_awaiting_commit,
        "poll is closed or has passed closes_at"
    );
    if let Some(head) = card.response_heads.get(actor) {
        anyhow::ensure!(
            arkret_sdk::MessageId::from_event_id(&head.poll_event_ref) == *poll_ref,
            "poll response head belongs to another poll"
        );
        Ok(vec![head.clone()])
    } else {
        anyhow::ensure!(
            !card.actor_has_voted(actor),
            "verified response Event identity is unavailable"
        );
        Ok(Vec::new())
    }
}

fn ensure_response_heads_match_operation(
    operation: &crate::operation::LocalOperation,
    response_heads: &[arkret_sdk::PollResponseHead],
) -> anyhow::Result<()> {
    let operation_heads = operation.payload().get("poll_response_heads");
    let expected_heads = if response_heads.is_empty() {
        None
    } else {
        Some(serde_json::to_value(response_heads)?)
    };
    anyhow::ensure!(
        operation_heads == expected_heads.as_ref(),
        "poll response heads differ from the typed operation"
    );
    Ok(())
}

pub(super) async fn submit_poll_operation(
    api: &TransportClient,
    state_store: crate::presentation::SharedStateStore,
    context: &PollSubmissionContext,
    operation: &crate::operation::LocalOperation,
    realm_id: &str,
    strand_id: &str,
    response_heads: Vec<arkret_sdk::PollResponseHead>,
) -> anyhow::Result<String> {
    let scope = operation.intent().scope_ref().clone();
    let store = state_store.handle();
    anyhow::ensure!(
        store.read(|state| state.active_authority().as_ref() == Some(&context.authority)),
        "poll authoring account changed"
    );
    let input = crate::mls::send_gate::MlsSendGateInput::capture(&store, &scope);
    let gate =
        crate::mls::send_gate::resolve_restorable_mls_send_gate(&input, &scope, &context.device_id)
            .await?;
    ensure_response_heads_match_operation(operation, &response_heads)?;
    let content = operation
        .payload()
        .get("content")
        .ok_or_else(|| anyhow::anyhow!("poll operation is missing its canonical Content Block"))?;
    let content_bytes = serde_json::to_vec(content)?;
    let event_id = match gate {
        crate::mls::send_gate::MlsSendGate::Plaintext => {
            api.event_submitter()?
                .submit_sdk_event(operation)
                .await?
                .event_id
        }
        crate::mls::send_gate::MlsSendGate::Encrypted(_) => {
            let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
            let build = crate::views::secure_send::build_secure_send(
                api,
                &store,
                realm_id,
                &context.authority,
                context.authority.principal_id.as_str(),
                &context.device_id,
                strand_id,
                &operation.local_operation_id().to_string(),
                None,
                &content_bytes,
                None,
                None,
            )
            .await
            .map_err(anyhow::Error::msg)?;
            let crate::views::secure_send::SecureWritePlan::Message(authoring) = build.message_plan
            else {
                anyhow::bail!("poll requires an ordinary encrypted Message");
            };
            let content = (authoring.plan)(None).map_err(anyhow::Error::msg)?;
            store
                .read(|state| state.begin_durable_flush())?
                .wait()
                .await?;
            fence.check_session_identity()?;
            // References inside an encrypted response remain encrypted. The
            // ordinary Message path never copies poll_response_heads outside.
            super::model::send_ordinary_chat_message_with_blob_refs(
                api,
                store.clone(),
                realm_id,
                build.effective_scope,
                strand_id,
                content,
                None,
                build.message_local_operation_id.to_string(),
                authoring.blob_refs,
                authoring.sealed_metadata,
                authoring.created_at,
            )
            .await
            .map_err(|failure| anyhow::anyhow!("{}", failure.detail()))?
            .event_id
        }
    };
    let accepted = arkret_sdk::EventId::new(event_id.clone())?;
    let message_id = arkret_sdk::MessageId::from_event_id(&accepted);
    state_store.write(|value| -> anyhow::Result<_> {
        let _: () = value.save_private_plaintext(
            realm_id,
            strand_id,
            &format!("message-content:{message_id}"),
            std::str::from_utf8(&content_bytes)?,
        );
        Ok(())
    })?;
    Ok(event_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn votes_and_revotes_require_a_complete_verified_head_projection() {
        let poll_ref = arkret_sdk::MessageId::new(
            "ak:message:AUg3kgXpMvW4kMuGtTepFkRVooX03jTSKInIfDj4dDvu".to_owned(),
        )
        .unwrap();
        let actor = crate::views::chat::tests::local_fixture_actor("did:web:alice.example");
        let mut draft = crate::messaging::polls::PollDraft::new();
        draft.question = "ship?".to_owned();
        draft.set_option(0, "yes".to_owned());
        draft.set_option(1, "no".to_owned());
        let mut card = crate::messaging::polls::PollCard::from_draft("accepted".to_owned(), &draft);
        card.poll_ref = Some(poll_ref.clone());
        assert!(verified_poll_response_heads(&card, &poll_ref, &actor).is_err());
        card.provisional = false;
        assert!(verified_poll_response_heads(&card, &poll_ref, &actor).is_ok());
        card.votes[0].push(actor.clone());
        assert!(verified_poll_response_heads(&card, &poll_ref, &actor).is_err());
        let head = arkret_sdk::PollResponseHead {
            poll_event_ref: arkret_sdk::EventId::new(poll_ref.as_str().replacen(
                "ak:message:",
                "ak:event:",
                1,
            ))
            .unwrap(),
            response_event_ref: arkret_sdk::EventId::new(
                "ak:event:AfqXI4jyBJWA5HRhSr3SdFP5Qb_2V210Q00mFqUjA7_z",
            )
            .unwrap(),
        };
        card.response_heads.insert(actor.clone(), head.clone());
        assert_eq!(
            verified_poll_response_heads(&card, &poll_ref, &actor).unwrap(),
            vec![head]
        );
        card.votes[0].clear();
        card.poll_ref = None;
        assert!(verified_poll_response_heads(&card, &poll_ref, &actor).is_err());
    }

    #[test]
    fn response_head_parameter_must_match_signed_operation_payload() {
        let poll = arkret_sdk::EventId::new(
            "ak:event:AUg3kgXpMvW4kMuGtTepFkRVooX03jTSKInIfDj4dDvu".to_owned(),
        )
        .unwrap();
        let head = arkret_sdk::PollResponseHead {
            poll_event_ref: poll.clone(),
            response_event_ref: arkret_sdk::EventId::new(
                "ak:event:AfqXI4jyBJWA5HRhSr3SdFP5Qb_2V210Q00mFqUjA7_z".to_owned(),
            )
            .unwrap(),
        };
        let operation = crate::messaging::polls::build_poll_vote_op_with_heads(
            "ak:realm:ATwcYH9whQqNBoigPl_CUBVI-Uq5clybecpwS8awgc1Q",
            "ak:did_core:web:alice.example",
            "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c",
            arkret_sdk::MessageId::from_event_id(&poll).as_str(),
            &["opt-0".to_owned()],
            vec![head.clone()],
        )
        .unwrap();
        assert!(ensure_response_heads_match_operation(&operation, &[head]).is_ok());
        assert!(ensure_response_heads_match_operation(&operation, &[]).is_err());
    }
}
