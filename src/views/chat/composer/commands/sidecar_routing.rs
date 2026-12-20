use super::*;

/// Reserve (or reuse) a private sidecar for already-structured, exact Agent
/// AccountId mentions, then submit the same unchanged draft in this Send action.
pub(in super::super) fn route_to_owned_sidecar(
    controller: ChatController,
    sidecar_session: Cage<Option<crate::sidecar::HostedSidecarState>>,
    sidecar_route_pending: Cage<bool>,
    route: OwnedSidecarRoute,
) {
    let status_msg = controller.status_msg;
    let Some(application) = application_context(controller) else {
        return;
    };
    let state_store = application.state_store.clone();
    let session_fence = match crate::transport::auth::AuthoringSessionFence::capture() {
        Ok(fence) => fence,
        Err(error) => {
            {
                let next_value = false;
                sidecar_route_pending.revise(|value| *value = next_value);
            };
            {
                let next_value = format!("Private Sidecar message was not sent: {error:#}");
                status_msg.revise(|value| *value = next_value);
            };
            return;
        }
    };
    let draft_fence = PendingSidecarDraftFence::capture(
        controller.draft,
        controller.mention_picker_state,
        controller.selected_channel,
    );
    super::super::super::task::dispatch(async move {
        let OwnedSidecarRoute {
            base_url,
            api_token,
            trace_id,
            realm_id,
            strand_id,
            actor,
            authority,
            controller_did,
            device_id,
            mentions_enabled,
            mentions,
            body,
            draft_at_send,
            participants,
        } = route;
        trace_private_send_stage("private_route_ensure_started");
        let addressed_agent_ids =
            owned_agent_ids_from_composer(mentions_enabled, &mentions, &participants, &actor);
        let sidecar_outcome = ensure_owned_sidecar(
            &base_url,
            api_token.clone(),
            &trace_id,
            &authority,
            &controller_did,
            &device_id,
            &realm_id,
            &strand_id,
            &addressed_agent_ids,
            controller.sidecar_plaintext.get_untracked()
                == Some((authority.clone(), realm_id.clone(), strand_id.clone())),
            state_store.clone(),
        )
        .await;
        trace_private_send_stage("private_route_ensure_finished");
        let current_private_mode = if let Ok(Some(sidecar)) = &sidecar_outcome {
            require_current_private_targets(
                &sidecar.view,
                &authority,
                &mentions,
                &addressed_agent_ids,
            )
        } else {
            Ok(())
        };
        let draft_unchanged = draft_fence.finish();
        trace_private_send_stage(if draft_unchanged {
            "private_route_draft_current"
        } else {
            "private_route_draft_replaced"
        });
        let same_session = session_fence.check().is_ok()
            && crate::presentation::current_context()
                .and_then(|context| context.active_account.try_get().ok().flatten())
                .is_some_and(|active| {
                    active.authority == authority && active.device_id == device_id
                });
        if !same_session {
            trace_private_send_stage("private_route_session_replaced");
            {
                let next_value = false;
                sidecar_route_pending.revise(|value| *value = next_value);
            };
            return;
        }
        if draft_unchanged && let Ok(Some(sidecar)) = &sidecar_outcome {
            let agents = mentions
                .iter()
                .filter_map(MentionNode::as_mention)
                .map(|m| m.subject_account_id.clone())
                .filter(|agent| {
                    agent.station_id == authority.station_id
                        && addressed_agent_ids
                            .iter()
                            .any(|id| id == agent.principal_id.as_str())
                })
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let enrollment = state_store.read(|store| {
                crate::sidecar::PersonalSidecarEnrollment::from_view(
                    &sidecar.view,
                    agents,
                    strand_id.clone(),
                    store,
                )
            });
            let restrictions = if !matches!(&enrollment, Ok(None)) {
                let rows = if let Ok(api) =
                    crate::transport::auth::authed_api_ready(&base_url, api_token.clone()).await
                    && let Ok(http) = api.sdk_http_client()
                {
                    super::super::access::restrictions::observations(&http, &sidecar.view)
                        .await
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                if session_fence.check().is_err()
                    || controller.selected_channel.get_untracked() != strand_id
                    || controller.draft.get_untracked().as_str() != draft_at_send
                {
                    sidecar_route_pending.revise(|value| *value = false);
                    return;
                }
                rows
            } else {
                Vec::new()
            };
            match enrollment {
                Ok(Some(mut pending)) => {
                    pending.restrictions = restrictions;
                    controller
                        .sidecar_enrollment
                        .revise(|value| *value = Some(pending));
                    sidecar_route_pending.revise(|value| *value = false);
                    return;
                }
                Err(error) => {
                    let reasons = restrictions
                        .iter()
                        .filter(|(id, _)| {
                            addressed_agent_ids
                                .iter()
                                .any(|target| target == id.principal_id.as_str())
                        })
                        .map(|(id, reason)| {
                            crate::i18n::tr_args(
                                super::super::access::restriction_label(*reason),
                                &[("agent", id.to_string())],
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    status_msg.revise(|value| {
                        *value = if reasons.is_empty() {
                            format!("Private draft retained: {error:#}")
                        } else {
                            reasons
                        }
                    });
                    sidecar_route_pending.revise(|value| *value = false);
                    return;
                }
                Ok(None) => {}
            }
        }
        if let Err(error) = current_private_mode {
            trace_private_send_stage("private_route_mode_rejected");
            {
                let next_value = false;
                sidecar_route_pending.revise(|value| *value = next_value);
            };
            {
                let next_value = format!("Private Sidecar message was not sent: {error:#}");
                status_msg.revise(|value| *value = next_value);
            };
            return;
        }
        match sidecar_outcome {
            Ok(Some(sidecar)) => {
                let OwnedSidecarEnsureResult {
                    sidecar_id,
                    view: sidecar_view,
                } = sidecar;
                if !draft_unchanged
                    || controller.draft.get_untracked().as_str() != draft_at_send
                    || controller.selected_channel.get_untracked().as_str() != strand_id
                {
                    trace_private_send_stage("private_route_draft_changed_before_access");
                    {
                        let next_value = false;
                        sidecar_route_pending.revise(|value| *value = next_value);
                    };
                    {
                        let next_value =
                            "Private Sidecar ready. The edited draft has not been sent.".to_owned();
                        status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
                let native_mls_ready = state_store
                    .read(|store| crate::sidecar::native_mls_ready_for_view(store, &sidecar_view));
                let addressed_agent_label =
                    sidecar_agent_label(&addressed_agent_ids, &participants);
                let session = crate::sidecar::HostedSidecarState {
                    trace_id,
                    controller_account_id: sidecar_view.sidecar.controller_account_id.clone(),
                    addressed_agent_ids: addressed_agent_ids.clone(),
                    addressed_agent_label,

                    source_realm_id: realm_id.clone(),
                    source_strand_id: strand_id.clone(),
                    sidecar_id: sidecar_id.clone(),
                    access_readiness: sidecar_view.access_readiness,

                    mls_context: sidecar_view.mls_context.clone(),
                    native_mls_ready,
                    plaintext_ready: crate::sidecar::is_plaintext(&sidecar_view)
                        && state_store.read(|s| crate::sidecar::host_ready(s, &sidecar_view)),
                    audience_revision_floor: sidecar_view.audience_state.audience_revision,
                    reviewed_audience_revision: Some(sidecar_view.audience_state.audience_revision),
                    reviewed_audience: Some(sidecar_view.participant_authority.clone()),
                    effective_endpoints: sidecar_view.effective_endpoints.clone(),
                    migrated_draft: String::new(),
                    opened_at: arkret_canonical::Timestamp::now(),
                };
                {
                    let next_value = Some(session.clone());
                    sidecar_session.revise(|value| *value = next_value);
                };
                let readiness_fence = PendingSidecarDraftFence::capture(
                    controller.draft,
                    controller.mention_picker_state,
                    controller.selected_channel,
                );
                let ready = wait_for_sidecar_access(
                    || async {
                        let api =
                            crate::transport::auth::authed_api_ready(&base_url, api_token.clone())
                                .await?;
                        let view = garth::sidecar_query::get(
                            &api.sdk_http_client()?,
                            &authority,
                            &sidecar_id,
                            Some(&realm_id),
                        )
                        .await?;
                        anyhow::ensure!(
                            view.participant_authority == sidecar_view.participant_authority
                                && view.audience_state.audience_revision
                                    == sidecar_view.audience_state.audience_revision
                                && view.sidecar.encryption_mode
                                    == sidecar_view.sidecar.encryption_mode
                                && view.mls_context.as_ref().map(|c| &c.genesis_event_ref)
                                    == sidecar_view
                                        .mls_context
                                        .as_ref()
                                        .map(|c| &c.genesis_event_ref)
                                && addressed_agent_ids.iter().all(|id| view
                                    .participant_authority
                                    .agents()
                                    .iter()
                                    .any(|agent| agent.agent_account_id.principal_id.as_str()
                                        == id
                                        && agent.agent_account_id.station_id
                                            == authority.station_id)),
                            "Private Sidecar access or addressed Agent changed"
                        );
                        let ready =
                            state_store.read(|store| crate::sidecar::host_ready(store, &view));
                        Ok(ready.then_some(view))
                    },
                    || {
                        session_fence.check()?;
                        anyhow::ensure!(
                            readiness_fence.is_current()
                                && controller.draft.get_untracked().as_str() == draft_at_send
                                && controller.selected_channel.get_untracked().as_str()
                                    == strand_id
                                && sidecar_session
                                    .get_untracked()
                                    .as_ref()
                                    .is_some_and(|open| {
                                        open.trace_id == session.trace_id
                                            && open.controller_account_id == authority
                                            && open.matches_route(&realm_id, &strand_id)
                                    }),
                            "Private Sidecar ready. The edited draft has not been sent"
                        );
                        Ok(())
                    },
                    60,
                )
                .await;
                trace_private_send_stage(if ready.is_ok() {
                    "private_route_access_wait_finished"
                } else {
                    "private_route_access_wait_failed"
                });
                let mode = if let Ok(view) = &ready {
                    require_current_private_targets(
                        view,
                        &authority,
                        &mentions,
                        &addressed_agent_ids,
                    )
                    .and_then(|_| session_fence.check())
                } else {
                    Ok(())
                };
                let unchanged = readiness_fence.finish()
                    && sidecar_session
                        .get_untracked()
                        .as_ref()
                        .is_some_and(|open| {
                            open.trace_id == session.trace_id
                                && open.controller_account_id == authority
                                && open.matches_route(&realm_id, &strand_id)
                        });
                if session_fence.check_session_identity().is_err() {
                    trace_private_send_stage("private_route_session_replaced_after_access");
                    {
                        let next_value = false;
                        sidecar_route_pending.revise(|value| *value = next_value);
                    };
                    return;
                }
                let ready_view = match ready.and_then(|view| mode.map(|_| view)) {
                    Ok(view) if unchanged => view,
                    outcome => {
                        trace_private_send_stage(if unchanged {
                            "private_route_access_or_mode_rejected"
                        } else {
                            "private_route_draft_or_host_replaced"
                        });
                        {
                            let next_value = false;
                            sidecar_route_pending.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = match outcome {
                                Err(error) => {
                                    format!("Private Sidecar message was not sent: {error:#}")
                                }
                                Ok(_) => {
                                    "Private Sidecar ready. The edited draft has not been sent."
                                        .to_owned()
                                }
                            };
                            status_msg.revise(|value| *value = next_value);
                        };
                        return;
                    }
                };
                let mut session = session;
                session.access_readiness = ready_view.access_readiness;

                session.mls_context = ready_view.mls_context.clone();
                session.native_mls_ready = !crate::sidecar::is_plaintext(&ready_view);
                session.plaintext_ready = crate::sidecar::is_plaintext(&ready_view);
                session.reviewed_audience_revision =
                    Some(ready_view.audience_state.audience_revision);
                session.reviewed_audience = Some(ready_view.participant_authority.clone());
                session.effective_endpoints = ready_view.effective_endpoints.clone();
                {
                    let next_value = Some(session.clone());
                    sidecar_session.revise(|value| *value = next_value);
                };
                {
                    let next_value = false;
                    sidecar_route_pending.revise(|value| *value = next_value);
                };
                let source_event_id = latest_source_event_anchor(
                    &controller.messages.get_untracked(),
                    &realm_id,
                    &strand_id,
                );
                trace_private_send_stage("private_route_submit_dispatched");
                send_sidecar_message_with_hosted(
                    controller,
                    sidecar_session,
                    SidecarSendRequest {
                        base_url,
                        api_token,
                        session,
                        addressed_agent_ids,
                        draft_at_send,
                        sidecar_strand_id: strand_id,
                        source_event_id,
                        actor,
                        authority,
                        device_id,
                        local_id: new_chat_local_id(),
                        body,
                        mentions,
                    },
                );
                return;
            }
            Ok(None) => {
                let next_value =
                    "Could not resolve an owned agent for the private sidecar.".to_owned();
                status_msg.revise(|value| *value = next_value);
            }
            Err(error) => {
                let next_value = format!("Could not open private AI sidecar: {error:#}");
                status_msg.revise(|value| *value = next_value);
            }
        }
        {
            let next_value = false;
            sidecar_route_pending.revise(|value| *value = next_value);
        };
    });
}

pub(super) fn require_current_private_targets(
    view: &arkret_sdk::SidecarView,
    controller: &arkret_sdk::AccountId,
    mentions: &[MentionNode],
    addressed_agent_ids: &[String],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        &view.sidecar.controller_account_id == controller && !addressed_agent_ids.is_empty(),
        "private Sidecar controller or recipient changed"
    );
    for id in addressed_agent_ids {
        anyhow::ensure!(
            mentions
                .iter()
                .filter_map(MentionNode::as_mention)
                .any(|mention| matches_private_recipient(
                    &mention.subject_account_id,
                    controller,
                    id,
                    &view
                        .participant_authority
                        .agents()
                        .iter()
                        .filter(|a| a.agent_account_id.station_id == controller.station_id)
                        .map(|a| a.agent_account_id.principal_id.clone())
                        .collect::<Vec<_>>()
                )),
            "private Agent is not enabled by its controller at the owning Station"
        );
    }
    Ok(())
}

pub(super) fn matches_private_recipient(
    account: &arkret_sdk::AccountId,
    controller: &arkret_sdk::AccountId,
    target: &str,
    desired: &[arkret_sdk::DidCoreId],
) -> bool {
    account.station_id == controller.station_id
        && account.principal_id.as_str() == target
        && desired.contains(&account.principal_id)
}

pub(super) async fn wait_for_sidecar_access<T, Read, ReadFuture, Check>(
    mut read: Read,
    mut check: Check,
    attempts: usize,
) -> anyhow::Result<T>
where
    Read: FnMut() -> ReadFuture,
    ReadFuture: std::future::Future<Output = anyhow::Result<Option<T>>>,
    Check: FnMut() -> anyhow::Result<()>,
{
    for attempt in 0..attempts {
        check()?;
        let ready = read().await?;
        check()?;
        if let Some(ready) = ready {
            return Ok(ready);
        }
        if attempt + 1 < attempts {
            crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(2)).await;
        }
    }
    anyhow::bail!("Private Sidecar access did not become ready; the draft has not been sent")
}
