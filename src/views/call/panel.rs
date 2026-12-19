use std::rc::Rc;

use glory::prelude::*;

use super::media::{
    FocusChange, install_and_capture, join_and_build_transport, media_error_label,
    submit_call_state_participant,
};
use super::projection::{
    build_roster, call_state_participant_actor_devices_map, call_state_participant_device_map,
    call_state_participant_identities, expected_participant_set, media_service_decrypts_enabled,
    media_service_selection, participant_list_from_input, reconcile_authoritative_roster,
    set_local_state,
};
use super::signaling::{
    apply_inbox_items, emit_async, emit_signal, end_call, relay_local_signals, spawn_reject,
};
use super::task::call_task;
use super::types::{
    CallParticipantView, CallStage, CallStartMode, RecordingState, SharedTransport,
    TranscriptionState,
};
use crate::media::rtc::{DesiredMedia, MediaJoinRequest};
use crate::presentation::{InksonContext, View};
use crate::transport::auth::with_event_submitter;

pub struct CallPanelProps {
    pub selected_realm_id: String,
    pub principal_id: String,
    pub device_id: String,
    pub call_id: String,
    pub peer: String,
    pub want_video: bool,
    pub incoming: bool,
}
pub fn call_panel(scope: &Scope, context: Rc<InksonContext>, props: CallPanelProps) -> View {
    let CallPanelProps {
        selected_realm_id,
        principal_id,
        device_id,
        call_id,
        peer,
        want_video,
        incoming,
    } = props;
    let (chat_origin, chat_peers) = context.take_chat_call().unzip();
    let chat_mode = chat_peers.as_ref().map(|peers| {
        if peers.len() == 1 {
            CallStartMode::P2p
        } else {
            CallStartMode::Sfu
        }
    });
    let token = context.token;
    let task_scope = scope.downgrade();
    // A4 — base_url / state_store from session context instead of props.
    let session_context = context.clone();
    let base_url = context.base_url.get();
    let state_store = session_context.state_store.clone();
    let active_account = session_context.active_account;
    // Sealing a Signal burns the SDK-owned AEAD nonce counter into the
    // persisted MLS snapshot before submit, so every emit needs the store
    // itself and not just the key-material descriptor.
    let signal_store = state_store.handle();
    let initial_stage = if incoming {
        CallStage::IncomingRinging
    } else if !call_id.is_empty() {
        CallStage::OutgoingRinging
    } else {
        CallStage::Idle
    };

    let stage = scope.cage(initial_stage);
    let status = scope.cage((String::new)());
    let last_error = scope.cage((String::new)());
    let mic_muted = scope.cage(false);
    let camera_on = scope.cage(want_video);
    let screen_sharing = scope.cage(false);
    let recording = scope.cage(RecordingState::Off);
    let transcription = scope.cage(TranscriptionState::Off);
    let recording_segment =
        scope.cage(Option::<(arkret_sdk::CallId, arkret_sdk::CallRecordingId)>::None);
    let transcript_segment =
        scope.cage(Option::<(arkret_sdk::CallId, arkret_sdk::CallRecordingId)>::None);
    let pending_capture = scope.cage(Option::<String>::None);
    let capture_confirmation = scope.cage(Option::<(String, String, arkret_sdk::AccountId)>::None);
    let mut participants = scope.cage((Vec::<CallParticipantView>::new)());
    let active_call_id = scope.cage(call_id.clone());
    let call_seq = scope.cage(0_u64);
    let active_realm = scope.cage(selected_realm_id.clone());
    let accepted_origin = scope.cage(None::<(String, String)>);
    let peer_input = scope.cage(peer.clone());
    let group_input = scope.cage(chat_peers.unwrap_or_default().join("\n"));
    let want_video_signal = scope.cage(want_video);
    let media_plaintext_confirmed = scope.cage(false);
    let confirmed_or_pending_leave = scope.cage(None::<arkret_sdk::StreamCommitId>);
    let can_confirm_leave = {
        let store = state_store.clone();
        let device = device_id.clone();
        let revision = context.state_revision;
        scope.bond(move || {
            let _ = revision.get();
            let call = active_call_id.get();
            let realm = active_realm.get();
            let blocked_leg = confirmed_or_pending_leave.get();
            if call.is_empty() {
                return false;
            }
            active_account.get().is_some_and(|account| {
                store.read(|store| {
                    super::media::accepted_leave(store, &realm, &call, &account.authority, &device)
                        .is_some_and(|(_, leg)| Some(leg) != blocked_leg)
                })
            })
        })
    };

    // Transport handle — `None` until a media session is joined.
    let transport = scope.cage(Option::<SharedTransport>::None);
    let transport_handle = transport;
    let active_leg = scope.cage(Option::<super::media::MediaLeg>::None);

    {
        let store = state_store.clone();
        let revision = context.state_revision;
        scope.effect(move || {
            let _ = revision.get();
            if let Some(transport) = transport_handle.get() {
                let devices = store.read(|s| {
                    call_state_participant_device_map(s, &active_realm.get(), &active_call_id.get())
                });
                transport.borrow_mut().update_roster(devices);
            }
        });
    }

    // Receive side: the app-level signaling hub (`crate::views::call_signals`)
    // the sync apply paths feed inbound `ak.call.signal` envelopes into. The
    // drain effect below consumes this call's inbox and applies each item to
    // the transport / FSM. Best-effort: `None` under isolated unit renders.
    let call_signal_hub = Some(context.call_signal_hub);

    // This panel now owns an active session for `call_id` (deep-link / dialer
    // start / accept). Mark it active so a re-delivered `invite` does not
    // raise a duplicate ring, and clear any pending incoming-ring state for it.
    if let Some(mut hub) = call_signal_hub {
        let store = state_store.clone();
        let revision = context.state_revision;
        scope.effect(move || {
            let id = active_call_id.get();
            let realm = active_realm.get();
            if id.is_empty() {
                return;
            }
            let target = (realm.clone(), id.clone());
            if accepted_origin.get().as_ref() != Some(&target) {
                // The signal product stores this invitation only after checking
                // the full scope against the accepted CallCreate. A bare route
                // or text field must not own, drain or clear hub state.
                let invited = hub.invitation_contexts.with(|contexts| {
                    contexts.get(&id).is_some_and(|delivery| {
                        crate::transport::media::call_scope::parent_scope(&realm)
                            .is_ok_and(|scope| delivery.invitation.scope_ref == scope)
                            && delivery.invitation.call_id.as_str() == id
                            && active_account.get().is_some_and(|account| {
                                account.authority == delivery.invitation.holder_account_id
                            })
                            && delivery.invitation.expires_at > crate::clock::now_utc()
                    })
                });
                if !invited || stage.get() != CallStage::IncomingRinging {
                    return;
                }
                accepted_origin.revise(|record| *record = Some(target));
            }
            match stage.get() {
                CallStage::IncomingRinging => {
                    let _ = revision.get();
                    let Some(account) = active_account.get() else {
                        return;
                    };
                    let actor = arkret_sdk::ActorId::account(account.authority).to_string();
                    let devices = store.read(|store| {
                        call_state_participant_actor_devices_map(store, &active_realm.get(), &id)
                    });
                    if devices.get(&actor).is_some_and(|set| {
                        set.iter()
                            .any(|device| device != account.device_id.as_str())
                    }) {
                        status.revise(|v| *v = "answered on another device".to_owned());
                        stage.revise(|v| *v = CallStage::Ended);
                    }
                }
                CallStage::OutgoingRinging | CallStage::Connecting | CallStage::Active => {
                    hub.mark_active(&id);
                }
                _ => {}
            }
        });
    }

    // Release hub per-call state (inbox + active flag + pending ring) when
    // the call ends, regardless of which path ended it (Leave / Decline /
    // Cancel / inbound hangup / reset). Keeps the hub from leaking inbox
    // entries across calls.
    if let Some(mut hub) = call_signal_hub {
        scope.effect(move || {
            if stage.get() == CallStage::Ended {
                let id = active_call_id.get();
                if accepted_origin.get().as_ref() == Some(&(active_realm.get(), id.clone())) {
                    hub.forget_call(&id);
                }
            }
        });
    }

    // Drain effect — consume this call's inbox and drive the transport / FSM.
    // Re-runs whenever the hub inbox or the active call id changes. Each item
    // is removed as it is consumed (`drain_call`). Reads of the inbox `Signal`
    // inside the effect subscribe it to inbox mutations the sync path makes.
    if let Some(mut hub) = call_signal_hub {
        let base = base_url.clone();
        let actor = principal_id.clone();
        let device = device_id.clone();
        let signal_store = signal_store.clone();
        let store = state_store.clone();
        let revision = context.state_revision;
        let pending = std::cell::RefCell::new(std::collections::VecDeque::new());
        scope.effect(move || {
            use arkret_sdk::CallSignalData;
            let call = active_call_id.get();
            let realm = active_realm.get();
            if accepted_origin.get().as_ref() != Some(&(realm.clone(), call.clone())) {
                return;
            }
            let _ = revision.get();
            let queued = hub.inbox.with(|inbox| inbox.get(&call).is_some_and(|q| !q.is_empty()));
            let mut waiting = pending.borrow_mut();
            if queued {
                waiting.extend(hub.drain_call(&call));
            }
            if waiting.is_empty() {
                return;
            }
            let mut items = Vec::new();
            let devices = store.read(|store| {
                call_state_participant_actor_devices_map(store, &realm, &call)
            });
            let has_transport = transport.get().is_some();
            waiting.retain(|item| {
                if item.call_id != call || item.realm_id != realm || stage.get() == CallStage::Ended {
                    return false;
                }
                if matches!(item.signal, CallSignalData::Offer(_) | CallSignalData::Answer(_) | CallSignalData::Candidate(_) | CallSignalData::Renegotiate(_))
                    && (!has_transport
                        || !devices
                            .get(&item.sender_actor)
                            .is_some_and(|set| set.contains(&item.sender_device)))
                {
                    return true;
                }
                if matches!(&item.signal, CallSignalData::Reject(data) if data.reason.as_str() == "call_already_answered") {
                    return false;
                }
                items.push(item.clone());
                false
            });
            // Keep one reorder window while authoritative joins catch up with signaling.
            waiting.truncate(256);
            drop(waiting);
            if items.is_empty() {
                return;
            }
            apply_inbox_items(
                items,
                transport,
                base.clone(),
                token,
                actor.clone(),
                device.clone(),
                active_realm.get(),
                call,
                call_seq,
                stage,
                status,
                last_error,
                participants,
                signal_store.clone(),
            );
        });
    }

    // Keep the displayed call roster aligned with authoritative `call_roster`
    // state across multi-device joins, per-device removals, and reconnects.
    {
        let store = state_store.clone();
        let revision = context.state_revision;
        scope.effect(move || {
            let _ = revision.get();
            if !matches!(stage.get(), CallStage::Connecting | CallStage::Active) {
                return;
            }
            let realm = active_realm.get();
            let call = active_call_id.get();
            if realm.is_empty()
                || call.is_empty()
                || accepted_origin.get().as_ref() != Some(&(realm.clone(), call.clone()))
            {
                return;
            }
            let local_account = active_account.get().map(|account| account.authority);
            let current = participants.get_untracked();
            if let Some(reconciled) = store.read(|store| {
                reconcile_authoritative_roster(
                    store,
                    &realm,
                    &call,
                    local_account.as_ref(),
                    &current,
                )
            }) && reconciled != current
            {
                participants.revise(|value| *value = reconciled);
            }
        });
    }

    let media_plaintext_confirmation_required = {
        let state_store = state_store.clone();
        let revision = context.state_revision;
        scope.bond(move || {
            let _ = revision.get();
            state_store.read(|store| media_service_decrypts_enabled(store, &active_realm.get()))
        })
    };
    // ── Start an outgoing call (1:1 or SFU). ─────────────────────────
    let pending_start = Rc::new(std::cell::RefCell::new(
        None::<futures_util::future::AbortHandle>,
    ));
    {
        let pending_start = pending_start.clone();
        scope.effect(move || {
            if stage.get() == CallStage::Ended
                && let Some(abort) = pending_start.borrow_mut().take()
            {
                abort.abort();
            }
        });
    }
    let start_call = {
        let pending_start = pending_start.clone();
        let context = context.clone();
        let task_scope = task_scope.clone();
        let state_store = state_store.clone();
        let base = base_url.clone();
        let actor = principal_id.clone();
        let device = device_id.clone();
        let signal_store = signal_store.clone();
        move |mode: CallStartMode| {
            if stage.get_untracked() != CallStage::Idle
                || (media_plaintext_confirmation_required.get_untracked()
                    && !media_plaintext_confirmed.get_untracked())
            {
                return;
            }
            let base = base.clone();
            let actor = actor.clone();
            let device = device.clone();
            let realm_id = active_realm.get();
            let api_token = token.get();
            let want_video = want_video_signal.get();
            let Some(account) = active_account.get() else {
                {
                    let next_value = "active account is unavailable".to_owned();
                    last_error.revise(|value| *value = next_value);
                };
                return;
            };

            let peers: Vec<String> = match mode {
                CallStartMode::P2p => {
                    super::projection::one_to_one_target(&peer_input.get(), &group_input.get())
                        .into_iter()
                        .collect()
                }
                CallStartMode::Sfu => participant_list_from_input(&group_input.get()),
            };

            let local = arkret_sdk::ActorId::account(account.authority.clone()).to_string();
            let holders: Option<std::collections::BTreeSet<_>> = peers
                .iter()
                .map(|peer| crate::mls_api_helpers::account_id_from_selector(peer))
                .collect();
            let Some(holders) =
                holders.filter(|ids| !ids.is_empty() && !ids.contains(&account.authority))
            else {
                last_error.revise(|value| *value = "Select a different participant with a complete account identity including its Station".to_owned());
                return;
            };
            let existing_call = active_call_id.get();
            let call_create_operation = if existing_call.is_empty() {
                let payload = arkret_sdk::CallCreatePayload {
                    initial_state: arkret_sdk::CallInitialState::Ringing,
                };
                match crate::transport::media::call_scope::parent_scope(&realm_id).and_then(
                    |scope| {
                        crate::operation::TypedOperationBuilder::new_for_actor::<
                            arkret_sdk::event_spec::CallCreate,
                        >(
                            scope,
                            arkret_sdk::ActorId::account(account.authority.clone()),
                            payload,
                        )
                        .build_sdk_event("inkson")
                    },
                ) {
                    Ok(operation) => Some(operation),
                    Err(error) => {
                        {
                            let next_value = format!("call create build failed: {error:#}");
                            last_error.revise(|value| *value = next_value);
                        };
                        return;
                    }
                }
            } else {
                None
            };
            let signal_store = signal_store.clone();
            let state_store = state_store.clone();
            stage.revise(|value| *value = CallStage::OutgoingRinging);
            last_error.revise(String::clear);
            let (abort, registration) = futures_util::future::AbortHandle::new_pair();
            pending_start.replace(Some(abort));
            let epoch = crate::identity::device_directory::session_cache_epoch();
            let outgoing = async move {
                // The Call is named by `retype(create.event_id)`, so the durable
                // genesis must be ACCEPTED before anything — participant state,
                // the media plane, signaling — can name this Call. Its id comes
                // from the receipt, never from a draft.
                let fresh_call = call_create_operation.is_some();
                let call = match call_create_operation {
                    Some(operation) => {
                        let call_realm = realm_id.clone();
                        let accepted = with_event_submitter(
                            &base,
                            api_token.clone(),
                            |submitter| async move {
                                let scope = crate::transport::media::call_scope::parent_scope(&call_realm)?;
                                let own = crate::transport::own_station_results::client_for_http(submitter.http()).await?;
                                crate::transport::media::call_scope::require_call_realm(&own, &scope).await?;
                                anyhow::ensure!(own.session()?.account_id() == submitter.authority()?, "Call initiation account changed");
                                let accepted = submitter.submit_sdk_event(&operation).await?;
                                anyhow::ensure!(
                                    accepted.is_committed() && accepted.commit.as_ref().is_some_and(|accepted_commit| {
                                        accepted_commit.event_ref.as_str() == accepted.event_id
                                            && accepted_commit.stream_ref.scope_ref()==scope
                                    }),
                                    "Call creation has no accepted Commit in the addressed Realm stream"
                                );
                                Ok(accepted)
                            },
                        )
                        .await;
                        match accepted {
                            Ok(accepted) => {
                                match arkret_sdk::EventId::new(accepted.event_id.clone()) {
                                    Ok(event_id) => {
                                        arkret_sdk::CallId::from_event_id(&event_id).to_string()
                                    }
                                    Err(error) => {
                                        {
                                            let next_value = format!(
                                                "accepted call create id is invalid: {error}"
                                            );
                                            last_error.revise(|value| *value = next_value);
                                            stage.revise(|value| *value = CallStage::Ended);
                                        };
                                        return;
                                    }
                                }
                            }
                            Err(err) => {
                                {
                                    let next_value =
                                        format!("call create failed: {}", err.display());
                                    last_error.revise(|value| *value = next_value);
                                    stage.revise(|value| *value = CallStage::Ended);
                                };
                                return;
                            }
                        }
                    }
                    None => existing_call,
                };
                let origin = async {
                    let scope = crate::transport::media::call_scope::parent_scope(&realm_id)?;
                    let id = arkret_sdk::CallId::new(call.clone())?;
                    let http =
                        crate::identity::session_refresh::provide_authenticated_sdk_client(&base)
                            .await?;
                    let own = crate::transport::own_station_results::client_for_http(&http).await?;
                    crate::transport::media::call_scope::require_call_origin(
                        &own,
                        &scope,
                        &id,
                        &account.authority,
                    )
                    .await?;
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if let Err(error) = origin {
                    last_error.revise(|value| *value = error.to_string());
                    stage.revise(|value| *value = CallStage::Ended);
                    return;
                }
                accepted_origin.revise(|record| *record = Some((realm_id.clone(), call.clone())));
                let (media_service_ids, focus_id, known_actor_devices) =
                    state_store.read(|store| {
                        let (media_service_ids, focus_id) =
                            media_service_selection(store, &realm_id);
                        (
                            media_service_ids,
                            focus_id,
                            call_state_participant_actor_devices_map(store, &realm_id, &call),
                        )
                    });
                {
                    let next_value = call.clone();
                    active_call_id.revise(|value| *value = next_value);
                };
                {
                    let next_value = 0;
                    call_seq.revise(|value| *value = next_value);
                };
                let mut roster = match build_roster(&local, &peers, &known_actor_devices) {
                    Ok(roster) => roster,
                    Err(error) => {
                        {
                            let next_value = format!("invalid call participant identity: {error}");
                            last_error.revise(|value| *value = next_value);
                            stage.revise(|value| *value = CallStage::Ended);
                        };
                        return;
                    }
                };
                state_store.read(|store| {
                    for participant in &mut roster {
                        if let Some(member) =
                            crate::mls_api_helpers::account_id_from_selector(&participant.actor_id)
                        {
                            participant.display_name = if member == account.authority {
                                crate::i18n::tr("call.control.you")
                            } else {
                                super::projection::call_account_name(store, &realm_id, &member)
                                    .unwrap_or_else(|| crate::i18n::tr("call.control.participant"))
                            };
                        }
                    }
                });
                {
                    let next_value = roster;
                    participants.revise(|value| *value = next_value);
                };
                {
                    let next_value = "placing call".to_owned();
                    status.revise(|value| *value = next_value);
                };
                // Evaluator-produced route material (service-surface.md §2.6
                // L183): fetch + verify the media service's signed resolution
                // and run it through the durable-floor / fail-closed route
                // evaluator. Any failure ends the call attempt visibly — the
                // token exchange never runs with unverified or empty routes.
                let verified_media_bindings = if mode == CallStartMode::P2p {
                    Vec::new()
                } else {
                    match crate::media::service_route::evaluate_media_routes(
                        &base,
                        &realm_id,
                        &media_service_ids,
                    )
                    .await
                    {
                        Ok(routes) => routes,
                        Err(error) => {
                            {
                                let next_value =
                                    format!("media route evaluation failed: {error:#}");
                                last_error.revise(|value| *value = next_value);
                            };
                            {
                                let next_value = CallStage::Ended;
                                stage.revise(|value| *value = next_value);
                            };
                            return;
                        }
                    }
                };
                // An Invite carries no SDP. The first Offer follows the winning
                // peer leg and the installation of its independent Call epoch.

                let desired = if want_video {
                    DesiredMedia::audio_video()
                } else {
                    DesiredMedia::audio_only()
                };
                let restored = if fresh_call || mode == CallStartMode::P2p {
                    Ok(None)
                } else {
                    state_store.read(|store| {
                        super::projection::accepted_refresh_context(
                            store,
                            &account.authority,
                            &account.device_id,
                            &realm_id,
                            &call,
                            &focus_id,
                        )
                    })
                };
                let join_context = if mode == CallStartMode::P2p {
                    None
                } else {
                    Some(match restored {
                        Ok(Some(context)) => context,
                        Ok(None) => match crate::media::rtc::voluntary_join_context(
                            &realm_id,
                            &call,
                            &account.authority,
                            &account.device_id,
                            &focus_id,
                            desired,
                            media_service_ids
                                .first()
                                .map(String::as_str)
                                .unwrap_or_default(),
                        ) {
                            Ok(context) => context,
                            Err(error) => {
                                {
                                    let next_value = media_error_label(error).to_owned();
                                    last_error.revise(|value| *value = next_value);
                                };
                                {
                                    let next_value = CallStage::Ended;
                                    stage.revise(|value| *value = next_value);
                                };
                                return;
                            }
                        },
                        Err(error) => {
                            {
                                let next_value =
                                    format!("media refresh recovery failed: {error:#}");
                                last_error.revise(|value| *value = next_value);
                            };
                            {
                                let next_value = CallStage::Ended;
                                stage.revise(|value| *value = next_value);
                            };
                            return;
                        }
                    })
                };
                let mut join = MediaJoinRequest {
                    account_id: account.authority.clone(),
                    join_context,
                    realm_id: realm_id.clone(),
                    call_id: call.clone(),
                    actor_id: actor.clone(),
                    device_id: device.clone(),
                    focus_id: focus_id.clone(),
                    epoch_id: 0,
                    desired_media: if want_video {
                        DesiredMedia::audio_video()
                    } else {
                        DesiredMedia::audio_only()
                    },
                    media_service_ids,
                    verified_media_bindings,
                    governance_evidence: None,
                    media_service_decryption_requested: false,
                };
                if mode == CallStartMode::P2p {
                    let result: std::result::Result<(), String> = async {
                        let local_join =
                            super::media::submit_peer_leg(&base, &api_token, &join, None).await?;
                        crate::mls::call::start(
                            &base,
                            &api_token,
                            &signal_store,
                            &join,
                            &local_join,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        let next = call_seq.get() + 1;
                        call_seq.revise(|seq| *seq = next);
                        super::signaling::emit_targeted_signal(
                            &base,
                            &api_token,
                            &realm_id,
                            &call,
                            &actor,
                            &device,
                            next,
                            arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
                                lifetime_ms: 60_000,
                                media: arkret_sdk::CallMediaSelection {
                                    audio: true,
                                    video: want_video,
                                    screen: Some(false),
                                },
                            }),
                            Some(&holders),
                            &signal_store,
                        )
                        .await?;
                        // The ringing notification has no SDP. Only an admitted peer leg can
                        // negotiate.
                        let mut ready = false;
                        for _ in 0..240 {
                            if !call_seq.is_alive() || stage.get() == CallStage::Ended {
                                return Ok(());
                            }
                            if signal_store.read(|s| {
                                super::projection::call_roster_participants(s, &realm_id, &call)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|entries| {
                                        entries.iter().any(|p| {
                                            p.actor_id
                                                .as_account_id()
                                                .is_some_and(|a| holders.contains(a))
                                        })
                                    })
                            }) {
                                ready = true;
                                break;
                            }
                            crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(
                                250,
                            ))
                            .await;
                        }
                        if !ready {
                            return Err("No peer leg was admitted during the invitation".into());
                        }
                        crate::mls::call::admit_peer(
                            &base,
                            &api_token,
                            &signal_store,
                            &join,
                            &local_join,
                            &holders,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        let (shared, ice) =
                            super::media::peer_transport(&base, &api_token, &join).await?;
                        let leg = super::media::MediaLeg::new(epoch, local_join);
                        super::media::bind_media_lease(&shared, &signal_store, &join, false, &leg)
                            .await?;
                        shared
                            .borrow_mut()
                            .start_local_capture()
                            .map_err(media_error_label)?;
                        shared
                            .borrow_mut()
                            .begin_offer()
                            .map_err(media_error_label)?;
                        let selection = arkret_sdk::CallMediaSelection {
                            audio: true,
                            video: want_video,
                            screen: Some(false),
                        };
                        active_leg.revise(|slot| {
                            super::media::MediaLeg::replace(slot, Some(leg.clone()))
                        });
                        transport_handle.revise(|value| *value = Some(shared.clone()));
                        relay_local_signals(
                            &shared,
                            &base,
                            &api_token,
                            &realm_id,
                            &call,
                            &actor,
                            &device,
                            call_seq,
                            Some((selection, &holders)),
                            None,
                            &signal_store,
                        )
                        .await?;
                        status.revise(|v| *v = "awaiting answer".to_owned());
                        stage.revise(|v| *v = CallStage::Connecting);
                        super::media::wait_for_media(&shared)
                            .await
                            .map_err(media_error_label)?;
                        leg.require(&signal_store, &join)?;
                        stage.revise(|v| *v = CallStage::Active);
                        status.revise(|v| *v = "connected".to_owned());
                        super::media::renew_peer_ice(
                            &shared,
                            &leg,
                            ice,
                            &base,
                            &api_token,
                            &join,
                            call_seq,
                            &signal_store,
                        )
                        .await
                    }
                    .await;
                    if active_call_id.get() == call && stage.get() != CallStage::Ended {
                        match result {
                            Ok(()) => {}
                            Err(err) => {
                                if let Some(t) = transport_handle.get() {
                                    t.borrow_mut().close();
                                }
                                last_error.revise(|v| *v = err);
                                stage.revise(|v| *v = CallStage::Ended);
                            }
                        }
                    }
                    return;
                }
                let (credentials, local_join) = match super::media::admit_focus_leg(
                    &base,
                    &api_token,
                    &join,
                    if fresh_call {
                        super::media::FocusAdmission::Origin
                    } else {
                        super::media::FocusAdmission::Existing
                    },
                )
                .await
                {
                    Ok(result) => result,
                    Err(error) => {
                        last_error.revise(|v| *v = error);
                        stage.revise(|v| *v = CallStage::Ended);
                        return;
                    }
                };
                if fresh_call {
                    let admission: Result<(), String> = async {
                        crate::mls::call::start(
                            &base,
                            &api_token,
                            &signal_store,
                            &join,
                            &local_join,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        let next = call_seq.get() + 1;
                        call_seq.revise(|seq| *seq = next);
                        super::signaling::emit_targeted_signal(
                            &base,
                            &api_token,
                            &realm_id,
                            &call,
                            &actor,
                            &device,
                            next,
                            arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
                                lifetime_ms: 60_000,
                                media: arkret_sdk::CallMediaSelection {
                                    audio: true,
                                    video: want_video,
                                    screen: Some(false),
                                },
                            }),
                            Some(&holders),
                            &signal_store,
                        )
                        .await?;
                        status.revise(|v| *v = "awaiting answer".to_owned());
                        crate::mls::call::admit_invited(
                            &base,
                            &api_token,
                            &signal_store,
                            &join,
                            &local_join,
                            &holders,
                        )
                        .await
                        .map_err(|e| e.to_string())
                    }
                    .await;
                    if let Err(error) = admission {
                        last_error.revise(|v| *v = error);
                        stage.revise(|v| *v = CallStage::Ended);
                        return;
                    }
                }
                match join_and_build_transport(
                    &base,
                    &api_token,
                    &mut join,
                    &signal_store,
                    credentials,
                    media_plaintext_confirmed.get(),
                )
                .await
                {
                    Ok((session, shared, per_sender_keys)) => {
                        let (known_participant_identities, known_participant_devices) =
                            signal_store.read(|s| {
                                (
                                    call_state_participant_identities(s, &realm_id, &call),
                                    call_state_participant_device_map(s, &realm_id, &call),
                                )
                            });
                        let leg = super::media::MediaLeg::new(epoch, local_join);
                        match mode {
                            CallStartMode::Sfu => {
                                let focus_sequence = call_seq.get() + 1;
                                if let Ok(focus_id) =
                                    arkret_sdk::NonEmptyString::new(focus_id.clone())
                                    && let Err(err) = emit_signal(
                                        &base,
                                        &api_token,
                                        &realm_id,
                                        &call,
                                        &actor,
                                        &device,
                                        focus_sequence,
                                        arkret_sdk::CallSignalData::FocusJoin(
                                            arkret_sdk::CallFocusSignalData { focus_id },
                                        ),
                                        &signal_store,
                                    )
                                    .await
                                {
                                    {
                                        let next_value = format!("focus join signal failed: {err}");
                                        last_error.revise(|value| *value = next_value);
                                    };
                                }
                                {
                                    let next_value = focus_sequence;
                                    call_seq.revise(|value| *value = next_value);
                                };
                                let expected = expected_participant_set(
                                    &known_participant_identities,
                                    &session.participant_id,
                                );
                                // MEDIA-2: seed the durable participant roster so
                                // the LiveKit `ParticipantConnected` callback can
                                // cross-check SFU identities fail-closed.
                                shared.borrow_mut().set_expected_participants(&expected);
                                // §8.1: hand the per-sender deriver + the durable
                                // identity→device_id map to the transport so each
                                // remote sender's frame key is recomputed and
                                // installed when it connects (receiver decrypt).
                                shared.borrow_mut().set_remote_key_source(
                                    per_sender_keys.clone(),
                                    known_participant_devices.clone(),
                                );
                                if let Err(error) = super::media::bind_media_lease(
                                    &shared,
                                    &signal_store,
                                    &join,
                                    true,
                                    &leg,
                                )
                                .await
                                {
                                    shared.borrow_mut().close();
                                    last_error.revise(|value| *value = error);
                                    stage.revise(|value| *value = CallStage::Ended);
                                    return;
                                }
                                if let Err(err) = install_and_capture(&shared, &session)
                                    .and_then(|_| shared.borrow_mut().connect_sfu(&session))
                                {
                                    {
                                        let next_value = media_error_label(err);
                                        last_error.revise(|value| *value = next_value);
                                    };
                                    {
                                        let next_value = CallStage::Ended;
                                        stage.revise(|value| *value = next_value);
                                    };
                                    return;
                                }
                                stage.revise(|value| *value = CallStage::Connecting);
                            }
                            CallStartMode::P2p => {}
                        }
                        stage.revise(|value| *value = CallStage::Connecting);
                        status.revise(|value| *value = "awaiting answer".to_owned());
                        active_leg.revise(|slot| {
                            super::media::MediaLeg::replace(slot, Some(leg.clone()))
                        });
                        transport_handle.revise(|value| *value = Some(shared.clone()));
                        if mode == CallStartMode::Sfu {
                            for _ in 0..480 {
                                if stage.get() != CallStage::Connecting
                                    || leg.require(&signal_store, &join).is_err()
                                {
                                    shared.borrow_mut().close();
                                    return;
                                }
                                if shared.borrow().state()
                                    == crate::rtc_transport::TransportState::Failed
                                {
                                    last_error
                                        .revise(|v| *v = "media connection failed".to_owned());
                                    stage.revise(|v| *v = CallStage::Ended);
                                    shared.borrow_mut().close();
                                    return;
                                }
                                if shared.borrow().state()
                                    == crate::rtc_transport::TransportState::Connected
                                    && !shared.borrow().remotes().is_empty()
                                {
                                    status.revise(|v| *v = "connected".to_owned());
                                    stage.revise(|v| *v = CallStage::Active);
                                    if let Err(error) = super::media::renew_sfu_credentials(
                                        &shared,
                                        session,
                                        &base,
                                        &api_token,
                                        &join,
                                        &signal_store,
                                        &leg,
                                        &super::media::SfuMediaControls {
                                            active_call: active_call_id,
                                            stage,
                                            status,
                                            mic_muted,
                                            camera_on,
                                            screen_sharing,
                                        },
                                    )
                                    .await
                                    {
                                        shared.borrow_mut().close();
                                        if active_call_id.get() == call
                                            && stage.get() != CallStage::Ended
                                        {
                                            last_error.revise(|v| *v = error);
                                            stage.revise(|v| *v = CallStage::Ended);
                                        }
                                    }
                                    return;
                                }
                                crate::runtime_helpers::sleep_for(
                                    std::time::Duration::from_millis(250),
                                )
                                .await;
                            }
                            shared.borrow_mut().close();
                            stage.revise(|v| *v = CallStage::Ended);
                            status.revise(|v| *v = "no answer".to_owned());
                        }
                    }
                    Err(err) => {
                        {
                            let next_value = media_error_label(err);
                            last_error.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = CallStage::Ended;
                            stage.revise(|value| *value = next_value);
                        };
                    }
                }
            };
            call_task(context.clone(), Some(task_scope.clone()), async move {
                let _ = futures_util::future::Abortable::new(outgoing, registration).await;
            });
        }
    };

    // Only an in-memory request from a chat action can start a new call.
    if let Some(mode) = chat_mode
        && !media_plaintext_confirmation_required.get_untracked()
    {
        start_call(mode);
    }

    // Only native current or a committed Start may declare a capture permission
    // active. These handles never stand in for a running encrypted recorder.
    {
        let state_store = state_store.clone();
        let revision = context.state_revision;
        scope.effect(move || {
            let _ = revision.get();
            let realm = active_realm.get();
            let call = active_call_id.get();
            let Ok(call_id) = arkret_sdk::CallId::new(call.clone()) else {
                return;
            };
            for kind in [
                arkret_sdk::RecordingCaptureKind::Recording,
                arkret_sdk::RecordingCaptureKind::Transcript,
            ] {
                let saved = if kind == arkret_sdk::RecordingCaptureKind::Recording {
                    recording_segment.get_untracked()
                } else {
                    transcript_segment.get_untracked()
                };
                let native = state_store.read(|store| {
                    super::projection::current_capture_segment(store, &realm, &call, kind)
                });
                let no_active_segment = matches!(&native, Ok(None));
                if let Ok(Some(id)) = native {
                    let next = Some((call_id.clone(), id));
                    if kind == arkret_sdk::RecordingCaptureKind::Recording {
                        if recording_segment.get_untracked() != next {
                            recording_segment.revise(|value| *value = next);
                        }
                        if recording.get_untracked() != RecordingState::Recording {
                            recording.revise(|value| *value = RecordingState::Recording);
                        }
                    } else {
                        if transcript_segment.get_untracked() != next {
                            transcript_segment.revise(|value| *value = next);
                        }
                        if transcription.get_untracked() != TranscriptionState::Transcribing {
                            transcription.revise(|value| *value = TranscriptionState::Transcribing);
                        }
                    }
                } else if no_active_segment
                    && saved
                        .as_ref()
                        .is_some_and(|(held_call, _)| held_call != &call_id)
                {
                    // Changing the displayed Call does not stop its old
                    // segment. This complete view has no active new segment.
                    if kind == arkret_sdk::RecordingCaptureKind::Recording {
                        recording_segment.revise(|value| *value = None);
                        recording.revise(|value| *value = RecordingState::Off);
                    } else {
                        transcript_segment.revise(|value| *value = None);
                        transcription.revise(|value| *value = TranscriptionState::Off);
                    }
                } else if let Some((held_call, segment)) = saved
                    && held_call == call_id
                    && state_store
                        .read(|store| {
                            super::projection::current_capture_stopped(
                                store, &realm, &call, &segment, kind,
                            )
                        })
                        .unwrap_or(false)
                {
                    let artifact_status = state_store
                        .read(|store| {
                            super::projection::current_capture_artifact_status(
                                store, &realm, &call, &segment, kind,
                            )
                        })
                        .ok()
                        .flatten();
                    if kind == arkret_sdk::RecordingCaptureKind::Recording {
                        let next_state = match artifact_status {
                            Some(arkret_sdk::CallCaptureResultStatus::Ready) => {
                                RecordingState::Ready
                            }
                            Some(arkret_sdk::CallCaptureResultStatus::Failed) => {
                                RecordingState::Failed
                            }
                            Some(arkret_sdk::CallCaptureResultStatus::Pending) | None => {
                                RecordingState::Stopped
                            }
                        };
                        if recording.get_untracked() != next_state {
                            recording.revise(|value| *value = next_state);
                        }
                    } else {
                        let next_state = match artifact_status {
                            Some(arkret_sdk::CallCaptureResultStatus::Ready) => {
                                TranscriptionState::Ready
                            }
                            Some(arkret_sdk::CallCaptureResultStatus::Failed) => {
                                TranscriptionState::Failed
                            }
                            Some(arkret_sdk::CallCaptureResultStatus::Pending) | None => {
                                TranscriptionState::Stopped
                            }
                        };
                        if transcription.get_untracked() != next_state {
                            transcription.revise(|value| *value = next_state);
                        }
                    }
                }
            }
        });
    }

    let start_confirmed_capture = {
        let capture_store = state_store.handle();
        let context = context.clone();
        let task_scope = task_scope.clone();
        let base = base_url.clone();
        move |capture_kind: String| {
            let kind = match capture_kind.as_str() {
                "recording" => arkret_sdk::RecordingCaptureKind::Recording,
                "transcript" => arkret_sdk::RecordingCaptureKind::Transcript,
                _ => return,
            };
            let Some(account) = active_account.get() else {
                last_error.revise(|value| *value = "active account is unavailable".to_owned());
                return;
            };
            if capture_confirmation.get_untracked()
                != Some((
                    active_realm.get(),
                    active_call_id.get(),
                    account.authority.clone(),
                ))
            {
                pending_capture.revise(|value| *value = None);
                last_error.revise(|value| {
                    *value = "capture confirmation belongs to a replaced Call or Account".to_owned()
                });
                return;
            }
            let capture_store = capture_store.clone();
            let actor = arkret_sdk::ActorId::account(account.authority);
            let base = base.clone();
            let realm = active_realm.get();
            let call = active_call_id.get();
            let api_token = token.get();
            let mode = if camera_on.get() {
                arkret_sdk::RecordingMode::AudioVideo
            } else {
                arkret_sdk::RecordingMode::AudioOnly
            };
            pending_capture.revise(|value| *value = None);
            capture_confirmation.revise(|value| *value = None);
            status.revise(|value| *value = "capture permission pending".to_owned());
            call_task(context.clone(), Some(task_scope.clone()), async move {
                let id = match arkret_sdk::CallRecordingId::new(format!(
                    "rtc-{capture_kind}-{}",
                    crate::operation::uuid_v7()
                )) {
                    Ok(id) => id,
                    Err(error) => {
                        last_error.revise(|value| *value = error.to_string());
                        return;
                    }
                };
                let Ok(call_id) = arkret_sdk::CallId::new(call.clone()) else {
                    return;
                };
                let submitted_id = id.clone();
                let selected_call = call.clone();
                let result = with_event_submitter(&base, api_token, |sub| async move {
                    match kind {
                        arkret_sdk::RecordingCaptureKind::Recording => {
                            crate::transport::media::submit_call_recording_start(
                                &sub,
                                &capture_store,
                                &realm,
                                &actor,
                                &call,
                                &submitted_id,
                                mode,
                            )
                            .await
                        }
                        arkret_sdk::RecordingCaptureKind::Transcript => {
                            crate::transport::media::submit_call_transcription_start(
                                &sub,
                                &capture_store,
                                &realm,
                                &actor,
                                &call,
                                &submitted_id,
                                mode,
                            )
                            .await
                        }
                    }
                })
                .await;
                if active_call_id.get_untracked() != selected_call {
                    return;
                }
                match result {
                    Ok(progress) if progress.status == garth::SendQueueStatus::Rejected => {
                        last_error.revise(|value| {
                            *value = progress
                                .rejection_reason_code
                                .unwrap_or_else(|| "capture permission rejected".to_owned())
                        });
                    }
                    Ok(progress) => {
                        let committed =
                            crate::transport::media::capture_progress_is_committed(&progress);
                        if kind == arkret_sdk::RecordingCaptureKind::Recording {
                            recording_segment.revise(|value| *value = Some((call_id, id)));
                            recording.revise(|value| {
                                *value = if committed {
                                    RecordingState::Recording
                                } else {
                                    RecordingState::Pending
                                }
                            });
                        } else {
                            transcript_segment.revise(|value| *value = Some((call_id, id)));
                            transcription.revise(|value| {
                                *value = if committed {
                                    TranscriptionState::Transcribing
                                } else {
                                    TranscriptionState::Pending
                                }
                            });
                        }
                        status.revise(|value| {
                            *value = if committed {
                                "capture permission accepted"
                            } else {
                                "capture permission pending"
                            }
                            .to_owned()
                        });
                    }
                    Err(error) => last_error.revise(|value| *value = error.display()),
                }
            });
        }
    };

    let stop_capture: Rc<dyn Fn(arkret_sdk::RecordingCaptureKind)> = {
        let context = context.clone();
        let task_scope = task_scope.clone();
        let base = base_url.clone();
        Rc::new(move |kind| {
            let Some(account) = active_account.get() else {
                last_error.revise(|value| *value = "active account is unavailable".to_owned());
                return;
            };
            let actor = arkret_sdk::ActorId::account(account.authority);
            let realm = active_realm.get();
            let call = active_call_id.get();
            let saved = if kind == arkret_sdk::RecordingCaptureKind::Recording {
                recording_segment.get()
            } else {
                transcript_segment.get()
            };
            if saved
                .as_ref()
                .is_some_and(|(held_call, _)| held_call.as_str() != call)
            {
                last_error
                    .revise(|value| *value = "capture segment belongs to another Call".to_owned());
                return;
            }
            let segment = saved.map(|(_, segment)| segment);
            let api_token = token.get();
            let base = base.clone();
            let selected_call = call.clone();
            status.revise(|value| *value = "capture Stop pending".to_owned());
            call_task(context.clone(), Some(task_scope.clone()), async move {
                let result = with_event_submitter(&base, api_token, |sub| async move {
                    crate::transport::media::submit_call_capture_stop(
                        &sub,
                        &realm,
                        &actor,
                        &call,
                        segment.as_ref(),
                        kind,
                    )
                    .await
                })
                .await;
                if active_call_id.get_untracked() != selected_call {
                    return;
                }
                match result {
                    Ok(outcome) if outcome.is_stopped() => {
                        if kind == arkret_sdk::RecordingCaptureKind::Recording {
                            recording.revise(|value| *value = RecordingState::Stopped);
                        } else {
                            transcription.revise(|value| *value = TranscriptionState::Stopped);
                        }
                        status.revise(|value| *value = "capture permission stopped".to_owned());
                    }
                    Ok(_) => status.revise(|value| *value = "capture Stop pending".to_owned()),
                    Err(error) => last_error.revise(|value| *value = error.display()),
                }
            });
        })
    };

    let mut callbacks = super::surface::Callbacks::default();
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-want-video-toggle", move || {
            let next = !want_video_signal.get();
            {
                let next_value = next;
                want_video_signal.revise(|value| *value = next_value);
            };
            {
                let next_value = next;
                camera_on.revise(|value| *value = next_value);
            };
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-start-voice-button", {
            let start = start_call.clone();
            move || start(CallStartMode::P2p)
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-start-group-button", {
            let start = start_call.clone();
            move || start(CallStartMode::Sfu)
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-cancel-button", {
            let pending_start = pending_start.clone();
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                if let Some(abort) = pending_start.borrow_mut().take() {
                    abort.abort();
                }
                if !active_call_id.get_untracked().is_empty() {
                    active_leg.revise(|slot| super::media::MediaLeg::replace(slot, None));
                    end_call(
                        &transport,
                        &base,
                        &token.get(),
                        &active_realm.get(),
                        &active_call_id.get(),
                        &actor,
                        &device,
                        call_seq,
                        signal_store.clone(),
                    );
                }
                {
                    let next_value = CallStage::Ended;
                    stage.revise(|value| *value = next_value);
                };
                {
                    let next_value = "cancelled".to_owned();
                    status.revise(|value| *value = next_value);
                };
            }
        });
    }
    {
        let state_store = state_store.clone();
        let context = context.clone();
        let task_scope = task_scope.clone();
        callbacks.add("call-accept-button", {
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                let base = base.clone();
                let actor = actor.clone();
                let device = device.clone();
                let realm_id = active_realm.get();
                let call = active_call_id.get();
                let api_token = token.get();
                let signal_store = signal_store.clone();
                let Some(account) = active_account.get() else {
                    {
                        let next_value = "active account is unavailable".to_owned();
                        last_error.revise(|value| *value = next_value);
                    };
                    return;
                };
                let (media_service_ids, focus_id) =
                    state_store.read(|store| media_service_selection(store, &realm_id));
                let want_video = want_video_signal.get();
                {
                    let next_value = CallStage::Connecting;
                    stage.revise(|value| *value = next_value);
                };
                {
                    let next_value = "answering".to_owned();
                    status.revise(|value| *value = next_value);
                };
                let epoch = crate::identity::device_directory::session_cache_epoch();
                call_task(context.clone(), Some(task_scope.clone()), async move {
                    // Evaluator-produced route material — same
                    // fail-closed gate as the outgoing path.

                    let delivery = call_signal_hub
                        .as_ref()
                        .and_then(|hub| hub.invitation_contexts.get().get(&call).cloned());
                    let Some(delivery) = delivery else {
                        {
                            let next_value =
                                "accepted invitation context is unavailable".to_owned();
                            last_error.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = CallStage::Ended;
                            stage.revise(|value| *value = next_value);
                        };
                        return;
                    };
                    let accepted_focus =
                        super::media::incoming_call_focus(&base, &realm_id, &call).await;
                    use arkret_models_collaboration::events_payloads::call::CallMode;
                    let first_answer = matches!(
                        &accepted_focus,
                        Ok((_, _, arkret_sdk::CallLifecycleState::Ringing))
                    );
                    let direct = match accepted_focus {
                        Ok((Some(focus), ..))
                            if matches!(focus.mode, CallMode::Sfu | CallMode::Mcu)
                                && focus
                                    .session_focus
                                    .as_ref()
                                    .is_some_and(|id| id.as_str() == focus_id) =>
                        {
                            false
                        }
                        Ok((focus, roster, _))
                            if focus.as_ref().is_none_or(|f| {
                                matches!(f.mode, CallMode::P2p | CallMode::Mesh)
                                    && f.session_focus.is_none()
                            }) && roster.iter().any(|p| {
                                p.actor_id == delivery.invitation.inviter_actor_id
                                    && match (&p.endpoint, &delivery.envelope.sender_device_id) {
                                        (
                                            arkret_wire::EndpointId::Device { device_id },
                                            Some(sender),
                                        ) => device_id == sender,
                                        (
                                            arkret_wire::EndpointId::AgentRuntime {
                                                verification_method,
                                            },
                                            None,
                                        ) => {
                                            *verification_method
                                                == delivery.envelope.proof.verification_method
                                        }
                                        _ => false,
                                    }
                            }) =>
                        {
                            true
                        }
                        result => {
                            last_error.revise(|v| {
                                *v = result.err().map_or_else(
                                    || {
                                        "Call roster or focus does not match the invitation"
                                            .to_owned()
                                    },
                                    |e| e.to_string(),
                                )
                            });
                            stage.revise(|v| *v = CallStage::Ended);
                            return;
                        }
                    };
                    let verified_media_bindings = if direct {
                        Vec::new()
                    } else {
                        match crate::media::service_route::evaluate_media_routes(
                            &base,
                            &realm_id,
                            &media_service_ids,
                        )
                        .await
                        {
                            Ok(routes) => routes,
                            Err(error) => {
                                {
                                    let next_value =
                                        format!("media route evaluation failed: {error:#}");
                                    last_error.revise(|value| *value = next_value);
                                };
                                {
                                    let next_value = CallStage::Ended;
                                    stage.revise(|value| *value = next_value);
                                };
                                return;
                            }
                        }
                    };
                    let join_context = (!direct).then(|| {
                        arkret_sdk::CallMediaJoinContext::Invitation(
                            arkret_sdk::CallInvitationJoinContext {
                                kind: arkret_sdk::CallInvitationJoinKind::Invitation,
                                invitation: delivery.invitation.clone(),
                                envelope: delivery.envelope,
                            },
                        )
                    });
                    let mut join = MediaJoinRequest {
                        account_id: account.authority.clone(),
                        join_context,
                        realm_id: realm_id.clone(),
                        call_id: call.clone(),
                        actor_id: actor.clone(),
                        device_id: device.clone(),
                        focus_id: focus_id.clone(),
                        epoch_id: 0,
                        desired_media: if want_video {
                            DesiredMedia::audio_video()
                        } else {
                            DesiredMedia::audio_only()
                        },
                        media_service_ids,
                        verified_media_bindings,
                        governance_evidence: None,
                        media_service_decryption_requested: false,
                    };
                    if direct {
                        let result: std::result::Result<(), String> = async {
                            let proof = arkret_sdk::CallAnswerInvitation::from_invitation(
                                &delivery.invitation,
                            )
                            .map_err(|e| e.to_string())?;
                            let local_join = super::media::submit_peer_leg(
                                &base,
                                &api_token,
                                &join,
                                Some(proof),
                            )
                            .await?;
                            let (shared, ice) =
                                super::media::peer_transport(&base, &api_token, &join).await?;
                            let leg = super::media::MediaLeg::new(epoch, local_join);
                            super::media::bind_media_lease(
                                &shared,
                                &signal_store,
                                &join,
                                false,
                                &leg,
                            )
                            .await?;
                            shared
                                .borrow_mut()
                                .start_local_capture()
                                .map_err(media_error_label)?;
                            active_leg.revise(|slot| {
                                super::media::MediaLeg::replace(slot, Some(leg.clone()))
                            });
                            transport_handle.revise(|v| *v = Some(shared.clone()));
                            super::media::wait_for_media(&shared)
                                .await
                                .map_err(media_error_label)?;
                            leg.require(&signal_store, &join)?;
                            super::media::finish_peer_answer(&base, &api_token, &join).await?;
                            leg.require(&signal_store, &join)?;
                            stage.revise(|v| *v = CallStage::Active);
                            status.revise(|v| *v = "connected".to_owned());
                            super::media::renew_peer_ice(
                                &shared,
                                &leg,
                                ice,
                                &base,
                                &api_token,
                                &join,
                                call_seq,
                                &signal_store,
                            )
                            .await
                        }
                        .await;
                        if active_call_id.get() == call && stage.get() != CallStage::Ended {
                            match result {
                                Ok(()) => {}
                                Err(err) => {
                                    if let Some(t) = transport_handle.get() {
                                        t.borrow_mut().close();
                                    }
                                    last_error.revise(|v| *v = err);
                                    stage.revise(|v| *v = CallStage::Ended);
                                    status.revise(|v| *v = "local media stopped".to_owned());
                                }
                            }
                        }
                        return;
                    }
                    let admission = async {
                        let proof =
                            arkret_sdk::CallAnswerInvitation::from_invitation(&delivery.invitation)
                                .map_err(|e| e.to_string())?;
                        super::media::admit_focus_leg(
                            &base,
                            &api_token,
                            &join,
                            super::media::FocusAdmission::Invitation {
                                proof,
                                first: first_answer,
                            },
                        )
                        .await
                    }
                    .await;
                    let (credentials, local_join) = match admission {
                        Ok(result) => result,
                        Err(error) => {
                            last_error.revise(|v| *v = error);
                            stage.revise(|v| *v = CallStage::Ended);
                            return;
                        }
                    };
                    match join_and_build_transport(
                        &base,
                        &api_token,
                        &mut join,
                        &signal_store,
                        credentials,
                        media_plaintext_confirmed.get(),
                    )
                    .await
                    {
                        Ok((session, shared, per_sender_keys)) => {
                            let (known_participant_identities, known_participant_devices) =
                                signal_store.read(|s| {
                                    (
                                        call_state_participant_identities(s, &realm_id, &call),
                                        call_state_participant_device_map(s, &realm_id, &call),
                                    )
                                });
                            if let Err(err) = shared.borrow_mut().install_frame_key(
                                &session.participant_id,
                                session.epoch_id,
                                &session.frame_key,
                            ) {
                                {
                                    let next_value = media_error_label(err);
                                    last_error.revise(|value| *value = next_value);
                                };
                                {
                                    let next_value = CallStage::Ended;
                                    stage.revise(|value| *value = next_value);
                                };
                                return;
                            }
                            if let Ok(focus_id) = arkret_sdk::NonEmptyString::new(focus_id.clone())
                            {
                                let _ = emit_signal(
                                    &base,
                                    &api_token,
                                    &realm_id,
                                    &call,
                                    &actor,
                                    &device,
                                    1,
                                    arkret_sdk::CallSignalData::FocusJoin(
                                        arkret_sdk::CallFocusSignalData { focus_id },
                                    ),
                                    &signal_store,
                                )
                                .await;
                            }
                            let expected = expected_participant_set(
                                &known_participant_identities,
                                &session.participant_id,
                            );
                            shared.borrow_mut().set_expected_participants(&expected);
                            // §8.1: hand the per-sender deriver +
                            // identity→device_id map so each remote
                            // sender's frame key is recomputed on
                            // connect (receiver decrypt).
                            shared.borrow_mut().set_remote_key_source(
                                per_sender_keys.clone(),
                                known_participant_devices.clone(),
                            );
                            let leg = super::media::MediaLeg::new(epoch, local_join);
                            if let Err(error) = super::media::bind_media_lease(
                                &shared,
                                &signal_store,
                                &join,
                                true,
                                &leg,
                            )
                            .await
                            {
                                shared.borrow_mut().close();
                                last_error.revise(|value| *value = error);
                                stage.revise(|value| *value = CallStage::Ended);
                                return;
                            }
                            let connect_result = { shared.borrow_mut().connect_sfu(&session) };
                            match connect_result {
                                Ok(()) => {
                                    active_leg.revise(|slot| {
                                        super::media::MediaLeg::replace(slot, Some(leg.clone()))
                                    });
                                    transport_handle.revise(|v| *v = Some(shared.clone()));
                                    if let Err(reason) = super::media::wait_for_media(&shared).await
                                    {
                                        shared.borrow_mut().close();
                                        last_error.revise(|v| *v = media_error_label(reason));
                                        stage.revise(|v| *v = CallStage::Ended);
                                        return;
                                    }
                                    if leg.require(&signal_store, &join).is_err() {
                                        shared.borrow_mut().close();
                                        return;
                                    }
                                    if first_answer
                                        && let Err(reason) = submit_call_state_participant(
                                            &base,
                                            &api_token,
                                            &realm_id,
                                            &call,
                                            &actor,
                                            &device,
                                            FocusChange::Activate,
                                            &session,
                                        )
                                        .await
                                    {
                                        last_error.revise(|v| *v = reason);
                                        stage.revise(|v| *v = CallStage::Ended);
                                        shared.borrow_mut().close();
                                        return;
                                    }
                                    if leg.require(&signal_store, &join).is_err() {
                                        shared.borrow_mut().close();
                                        return;
                                    }
                                    {
                                        let next_value = CallStage::Active;
                                        stage.revise(|value| *value = next_value);
                                    };
                                    {
                                        let next_value = "connected".to_owned();
                                        status.revise(|value| *value = next_value);
                                    };
                                    if let Err(error) = super::media::renew_sfu_credentials(
                                        &shared,
                                        session,
                                        &base,
                                        &api_token,
                                        &join,
                                        &signal_store,
                                        &leg,
                                        &super::media::SfuMediaControls {
                                            active_call: active_call_id,
                                            stage,
                                            status,
                                            mic_muted,
                                            camera_on,
                                            screen_sharing,
                                        },
                                    )
                                    .await
                                    {
                                        shared.borrow_mut().close();
                                        if active_call_id.get() == call
                                            && stage.get() != CallStage::Ended
                                        {
                                            last_error.revise(|v| *v = error);
                                            stage.revise(|v| *v = CallStage::Ended);
                                        }
                                    }
                                }
                                Err(err) => {
                                    // Honestly not-ready (desktop) — do not
                                    // Do not publish a connected state for a failed transport.
                                    last_error.revise(|value| *value = media_error_label(err));
                                    {
                                        let next_value = CallStage::Ended;
                                        stage.revise(|value| *value = next_value);
                                    };
                                }
                            }
                        }
                        Err(err) => {
                            {
                                let next_value = media_error_label(err);
                                last_error.revise(|value| *value = next_value);
                            };
                            {
                                let next_value = CallStage::Ended;
                                stage.revise(|value| *value = next_value);
                            };
                        }
                    }
                });
            }
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-decline-button", {
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                let _ = crate::media::rtc::MEDIA_TOKEN_TTL_MAX_SECS;
                spawn_reject(
                    base.clone(),
                    token.get(),
                    active_realm.get(),
                    active_call_id.get(),
                    actor.clone(),
                    device.clone(),
                    signal_store.clone(),
                );
                {
                    let next_value = CallStage::Ended;
                    stage.revise(|value| *value = next_value);
                };
                {
                    let next_value = "declined".to_owned();
                    status.revise(|value| *value = next_value);
                };
            }
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-mute-button", {
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                let next = !mic_muted.get();
                if !next
                    && !signal_store.read(|s| {
                        active_leg
                            .get()
                            .and_then(|leg| {
                                leg.current(s, &active_realm.get(), &active_call_id.get())
                            })
                            .is_some_and(|m| m.audio)
                    })
                {
                    return;
                }
                {
                    let next_value = next;
                    mic_muted.revise(|value| *value = next_value);
                };
                if let Some(t) = transport.get() {
                    let _ = t.borrow_mut().set_audio_muted(next);
                }
                set_local_state(
                    &mut participants,
                    &actor,
                    &device,
                    next,
                    screen_sharing.get(),
                );
                emit_async(
                    &base,
                    &token.get(),
                    &active_realm.get(),
                    &active_call_id.get(),
                    &actor,
                    &device,
                    arkret_sdk::CallSignalData::MuteState(arkret_sdk::CallMuteStateSignalData {
                        audio_muted: next,
                        video_muted: !camera_on.get(),
                        changed_by: arkret_sdk::MuteChangedBy::SelfActor,
                        target_actor_id: None,
                        target_endpoint: None,
                    }),
                    call_seq,
                    signal_store.clone(),
                );
            }
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-camera-button", move || {
            let next = !camera_on.get();
            if next
                && !_state_store.read(|s| {
                    active_leg
                        .get()
                        .and_then(|leg| leg.current(s, &active_realm.get(), &active_call_id.get()))
                        .is_some_and(|m| m.video)
                })
            {
                return;
            }
            {
                let next_value = next;
                camera_on.revise(|value| *value = next_value);
            };
            if let Some(t) = transport.get() {
                let _ = t.borrow_mut().set_video_muted(!next);
            }
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-screen-share-button", {
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                let Some(transport) = transport.get() else {
                    return;
                };
                if transport.borrow().state() != crate::rtc_transport::TransportState::Connected {
                    return;
                }
                let next = !screen_sharing.get();
                if next
                    && !signal_store.read(|s| {
                        active_leg
                            .get()
                            .and_then(|leg| {
                                leg.current(s, &active_realm.get(), &active_call_id.get())
                            })
                            .is_some_and(|m| m.screen)
                    })
                {
                    return;
                }
                if transport.borrow_mut().set_screen_share(next).is_err() {
                    return;
                }
                {
                    let next_value = next;
                    screen_sharing.revise(|value| *value = next_value);
                };
                set_local_state(&mut participants, &actor, &device, mic_muted.get(), next);
                emit_async(
                    &base,
                    &token.get(),
                    &active_realm.get(),
                    &active_call_id.get(),
                    &actor,
                    &device,
                    arkret_sdk::CallSignalData::MediaState(arkret_sdk::CallMediaStateSignalData {
                        screen: Some(arkret_sdk::ScreenMediaState {
                            enabled: next,
                            source_id: None,
                            with_audio: None,
                        }),
                    }),
                    call_seq,
                    signal_store.clone(),
                );
            }
        });
    }
    {
        let state_store = state_store.clone();
        let stop_capture = stop_capture.clone();
        callbacks.add("call-record-button", move || {
            if recording.get().is_active_capture() {
                stop_capture(arkret_sdk::RecordingCaptureKind::Recording);
                return;
            }
            if let Err(error) = state_store.read(|store| {
                super::projection::capture_start_available(
                    store,
                    &active_realm.get(),
                    &active_call_id.get(),
                    arkret_sdk::RecordingCaptureKind::Recording,
                )
            }) {
                last_error.revise(|value| *value = error.to_string());
                return;
            }
            let Some(account) = active_account.get() else {
                last_error.revise(|value| *value = "active account is unavailable".to_owned());
                return;
            };
            capture_confirmation.revise(|value| {
                *value = Some((active_realm.get(), active_call_id.get(), account.authority))
            });
            pending_capture.revise(|value| *value = Some("recording".to_owned()));
            status.revise(|value| *value = "confirm recording".to_owned());
        });
    }
    {
        let state_store = state_store.clone();
        let stop_capture = stop_capture.clone();
        callbacks.add("call-transcribe-button", move || {
            if transcription.get().is_active_capture() {
                stop_capture(arkret_sdk::RecordingCaptureKind::Transcript);
                return;
            }
            if let Err(error) = state_store.read(|store| {
                super::projection::capture_start_available(
                    store,
                    &active_realm.get(),
                    &active_call_id.get(),
                    arkret_sdk::RecordingCaptureKind::Transcript,
                )
            }) {
                last_error.revise(|value| *value = error.to_string());
                return;
            }
            let Some(account) = active_account.get() else {
                last_error.revise(|value| *value = "active account is unavailable".to_owned());
                return;
            };
            capture_confirmation.revise(|value| {
                *value = Some((active_realm.get(), active_call_id.get(), account.authority))
            });
            pending_capture.revise(|value| *value = Some("transcript".to_owned()));
            status.revise(|value| *value = "confirm transcription".to_owned());
        });
    }
    {
        let state_store = state_store.clone();
        let context = context.clone();
        let task_scope = task_scope.clone();
        callbacks.add("call-leave-button", {
            let base = base_url.clone();
            let actor = principal_id.clone();
            let device = device_id.clone();
            let signal_store = signal_store.clone();
            move || {
                let realm = active_realm.get();
                let call = active_call_id.get();
                let api_token = token.get();
                let leave = active_account.get().and_then(|account| {
                    state_store.read(|store| {
                        super::media::accepted_leave(
                            store,
                            &realm,
                            &call,
                            &account.authority,
                            &device,
                        )
                    })
                });
                active_leg.revise(|slot| super::media::MediaLeg::replace(slot, None));
                end_call(
                    &transport,
                    &base,
                    &api_token,
                    &realm,
                    &call,
                    &actor,
                    &device,
                    call_seq,
                    signal_store.clone(),
                );
                stage.revise(|value| *value = CallStage::Ended);
                pending_capture.revise(|value| *value = None);
                status.revise(|value| *value = "local media stopped".to_owned());
                if let Some((leave, leg)) = leave
                    && confirmed_or_pending_leave.get_untracked().as_ref() != Some(&leg)
                {
                    confirmed_or_pending_leave.revise(|value| *value = Some(leg.clone()));
                    let base = base.clone();
                    let actor = actor.clone();
                    call_task(context.clone(), Some(task_scope.clone()), async move {
                        let result = super::media::submit_call_payload(
                            &base, &api_token, &realm, &actor, leave,
                        )
                        .await;
                        if active_call_id.get_untracked() != call
                            || active_realm.get_untracked() != realm
                        {
                            return;
                        }
                        match result {
                            Ok(_) => {
                                status.revise(|value| *value = "left call".to_owned());
                            }
                            Err(error) => {
                                confirmed_or_pending_leave.revise(|value| {
                                    if value.as_ref() == Some(&leg) {
                                        *value = None;
                                    }
                                });
                                last_error.revise(|value| {
                                    *value = format!("leave not confirmed: {error}")
                                });
                            }
                        }
                    });
                }
            }
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-capture-cancel-button", move || {
            {
                let next_value = None;
                pending_capture.revise(|value| *value = next_value);
            };
            {
                let next_value = "capture cancelled".to_owned();
                status.revise(|value| *value = next_value);
            };
        });
    }
    {
        let _state_store = state_store.clone();
        let _context = context.clone();
        let _task_scope = task_scope.clone();
        callbacks.add("call-reset-button", move || {
            {
                let next_value = CallStage::Idle;
                stage.revise(|value| *value = next_value);
            };
            {
                let next_value = String::new();
                active_call_id.revise(|value| *value = next_value);
            };
            {
                let next_value = Vec::new();
                participants.revise(|value| *value = next_value);
            };
            active_leg.revise(|slot| super::media::MediaLeg::replace(slot, None));
            transport_handle.revise(|value| *value = None);
            {
                let next_value = None;
                pending_capture.revise(|value| *value = next_value);
            };
            {
                let next_value = 0;
                call_seq.revise(|value| *value = next_value);
            };
            {
                let next_value = String::new();
                status.revise(|value| *value = next_value);
            };
        });
    }
    if let Some(origin) = chat_origin {
        let context = context.clone();
        callbacks.add("call-back-to-chat", move || {
            context.navigate(origin.clone())
        });
    }
    let capture = start_confirmed_capture.clone();
    callbacks.add("call-capture-confirm-button", move || {
        if let Some(kind) = pending_capture.get_untracked() {
            capture(kind);
        }
    });

    let cleanup_transport = transport;
    let _ = scope.on_cleanup(move || {
        if let Ok(Some(transport)) = cleanup_transport.try_get() {
            transport.borrow_mut().close();
        }
    });
    let controls = super::surface::surface(
        scope,
        context.clone(),
        super::surface::CallSurface {
            chat_mode,
            outgoing: !incoming,
            stage,
            status,
            last_error,
            mic_muted,
            camera_on,
            screen_sharing,
            recording,
            transcription,
            pending_capture,
            participants,
            active_call_id,
            active_realm,
            peer_input,
            group_input,
            want_video_signal,
            media_plaintext_confirmed,
            can_confirm_leave,
            call_seq,
        },
        callbacks,
        media_plaintext_confirmation_required,
        principal_id,
        device_id,
    );
    let Ok(sidecar_id) = arkret_sdk::RealmId::new(selected_realm_id) else {
        return controls;
    };
    if !context
        .state_store
        .read(|store| store.verified_sidecar_inputs(sidecar_id.as_str()).is_ok())
    {
        return controls;
    }
    let history = super::history::panel(
        scope,
        context,
        arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id,
        },
    );
    crate::presentation::widgets::stack("call-with-history", vec![controls, history])
}
