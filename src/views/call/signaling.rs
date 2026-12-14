use glory::prelude::*;

use super::media::media_error_label;
use super::types::{CallParticipantView, CallStage, SharedTransport};
use crate::rtc_transport::LocalSignal;
use crate::transport::auth::with_event_submitter;
use crate::views::call_signals::CallSignalInboxItem;

/// Drain and relay any local SDP/ICE signaling produced by the transport.
pub(super) async fn relay_local_signals(
    transport: &SharedTransport,
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    call_seq: Cage<u64>,
    initial_invite: Option<(
        arkret_sdk::CallMediaSelection,
        &std::collections::BTreeSet<arkret_sdk::AccountId>,
    )>,
    initial_answer: Option<arkret_sdk::CallMediaSelection>,
    state_store: &crate::runtime::input::StateStoreHandle,
) -> std::result::Result<(), String> {
    let pending = transport.borrow_mut().drain_local_signals();
    let signals = pending.await.map_err(media_error_label)?;
    for signal in signals {
        if !call_seq.is_alive() {
            break;
        }
        let sequence = call_seq.get() + 1;
        {
            let next_value = sequence;
            call_seq.revise(|value| *value = next_value);
        };
        let signal = match signal {
            LocalSignal::Offer { sdp, ice_restart } => {
                let offer = arkret_sdk::SessionDescription {
                    sdp_type: arkret_sdk::SessionDescriptionType::Offer,
                    sdp,
                };
                if let Some(media) = initial_invite.as_ref().map(|(media, _)| media.clone()) {
                    arkret_sdk::CallSignalData::Offer(
                        arkret_models_collaboration::call_signal::CallOfferSignalData {
                            offer,
                            media,
                        },
                    )
                } else {
                    arkret_sdk::CallSignalData::Renegotiate(arkret_sdk::CallRenegotiateSignalData {
                        reason: if ice_restart {
                            arkret_sdk::RenegotiationReason::IceRestart
                        } else {
                            arkret_sdk::RenegotiationReason::AddTrack
                        },
                        ice_restart,
                        offer: Some(offer),
                        answer: None,
                        media: None,
                    })
                }
            }
            LocalSignal::Answer { sdp, ice_restart } => {
                let answer = arkret_sdk::SessionDescription {
                    sdp_type: arkret_sdk::SessionDescriptionType::Answer,
                    sdp,
                };
                match &initial_answer {
                    Some(media) => {
                        arkret_sdk::CallSignalData::Answer(arkret_sdk::CallAnswerSignalData {
                            answer,
                            accepted_media: media.clone(),
                        })
                    }
                    None => arkret_sdk::CallSignalData::Renegotiate(
                        arkret_sdk::CallRenegotiateSignalData {
                            reason: if ice_restart {
                                arkret_sdk::RenegotiationReason::IceRestart
                            } else {
                                arkret_sdk::RenegotiationReason::AddTrack
                            },
                            ice_restart,
                            offer: None,
                            answer: Some(answer),
                            media: None,
                        },
                    ),
                }
            }
            LocalSignal::Candidate {
                candidate,
                sdp_mid,
                sdp_m_line_index,
            } => arkret_sdk::CallSignalData::Candidate(arkret_sdk::CallCandidateSignalData {
                candidates: vec![arkret_sdk::IceCandidate {
                    candidate,
                    sdp_mid,
                    sdp_m_line_index,
                }],
            }),
        };
        let result = emit_targeted_signal(
            base,
            api_token,
            realm_id,
            call_id,
            actor,
            device,
            sequence,
            signal,
            None,
            state_store,
        )
        .await;
        result?;
    }
    // The product Invite and ordinary ICE rail are delivered independently.
    // Keep the caller's candidates on the transport until the accepted peer's
    // Answer arrives. A later sequence must not overtake the ringing Invite.
    if initial_invite.is_some() {
        return Ok(());
    }
    if let Some(mut candidates) = transport.borrow_mut().take_candidates() {
        let (base, api_token, realm, call, actor, device) = (
            base.to_owned(),
            api_token.to_owned(),
            realm_id.to_owned(),
            call_id.to_owned(),
            actor.to_owned(),
            device.to_owned(),
        );
        let store = state_store.clone();
        dispatch_signal_work(async move {
            while let Some(LocalSignal::Candidate {
                candidate,
                sdp_mid,
                sdp_m_line_index,
            }) = candidates.recv().await
            {
                if !call_seq.is_alive() {
                    break;
                }
                let next = call_seq.get() + 1;
                call_seq.revise(|seq| *seq = next);
                let data =
                    arkret_sdk::CallSignalData::Candidate(arkret_sdk::CallCandidateSignalData {
                        candidates: vec![arkret_sdk::IceCandidate {
                            candidate,
                            sdp_mid,
                            sdp_m_line_index,
                        }],
                    });
                if let Err(reason) = emit_signal(
                    &base, &api_token, &realm, &call, &actor, &device, next, data, &store,
                )
                .await
                {
                    tracing::warn!(%reason, "call ICE candidate delivery failed");
                }
            }
        });
    }
    Ok(())
}

/// Apply a batch of inbound `ak.call.signal` items (the receive side) to the
/// transport and the call FSM.
///
/// Routing per `signal_kind` (`data` shapes mirror the sender side —
/// `signal::SignalPayload::CallSignal` / `relay_local_signals`):
///   * `answer`               — initial accepted media and its SDP answer.
///   * `renegotiate` w/ offer  — `transport.accept_offer(sdp)`, then relay the locally-produced
///     answer back to the peer.
///   * `renegotiate` w/ answer — `transport.accept_answer(sdp)`.
///   * `candidate`            — `transport.add_remote_candidate(...)`.
///   * hangup ends only the sender leg; a reject can close the pending call.
///   * `mute_state` / `media_state` / `speaking` — update the peer's roster tile.
///   * `moderation`           — apply; if this device is the kick/ban target, end the call.
///
/// SDP / candidate writes that produce local signals (the answer from an
/// applied offer) are relayed back to the peer via [`relay_local_signals`].
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_inbox_items(
    items: Vec<CallSignalInboxItem>,
    transport: Cage<Option<SharedTransport>>,
    base: String,
    token: Cage<String>,
    actor: String,
    device: String,
    realm_id: String,
    call_id: String,
    mut call_seq: Cage<u64>,
    stage: Cage<CallStage>,
    status: Cage<String>,
    last_error: Cage<String>,
    mut participants: Cage<Vec<CallParticipantView>>,
    relay_store: crate::runtime::input::StateStoreHandle,
) {
    // Items that need an async relay (offer → answer) defer to a single
    // spawned task after the synchronous transport mutations are applied, so
    // we never hold a transport borrow across an `.await`.
    let mut relay_after = false;
    let mut answer_media = None;
    for item in items {
        match &item.signal {
            arkret_sdk::CallSignalData::Offer(data) => {
                if let Some(t) = transport.get() {
                    match t.borrow_mut().accept_offer(&data.offer.sdp) {
                        Ok(()) => {
                            relay_after = true;
                            answer_media = Some(data.media.clone());
                        }
                        Err(error) => last_error.revise(|value| *value = media_error_label(error)),
                    };
                }
            }
            arkret_sdk::CallSignalData::Answer(data) => {
                if let Some(t) = transport.get() {
                    match t.borrow_mut().accept_answer(&data.answer.sdp) {
                        Ok(()) => {
                            relay_after = true;
                            stage.revise(|value| *value = CallStage::Connecting);
                        }
                        Err(err) => {
                            let next_value = media_error_label(err);
                            last_error.revise(|value| *value = next_value);
                        }
                    }
                }
            }
            arkret_sdk::CallSignalData::Renegotiate(data) => {
                if let Some(offer) = &data.offer {
                    if let Some(t) = transport.get() {
                        let answer = if data.ice_restart {
                            t.borrow_mut().answer_ice_restart(&offer.sdp)
                        } else {
                            t.borrow_mut().accept_offer(&offer.sdp)
                        };
                        match answer {
                            Ok(()) => {
                                relay_after = true;
                                if stage.get() != CallStage::Active {
                                    stage.revise(|value| *value = CallStage::Connecting);
                                    status.revise(|value| {
                                        *value = "applying remote offer".to_owned()
                                    });
                                }
                            }
                            Err(err) => {
                                let next_value = media_error_label(err);
                                last_error.revise(|value| *value = next_value);
                            }
                        }
                    }
                } else if let Some(answer) = &data.answer
                    && let Some(t) = transport.get()
                {
                    match t.borrow_mut().accept_answer(&answer.sdp) {
                        Ok(()) => {
                            {
                                let next_value = CallStage::Active;
                                stage.revise(|value| *value = next_value);
                            };
                            {
                                let next_value = "connected".to_owned();
                                status.revise(|value| *value = next_value);
                            };
                        }
                        Err(err) => {
                            let next_value = media_error_label(err);
                            last_error.revise(|value| *value = next_value);
                        }
                    }
                }
            }
            arkret_sdk::CallSignalData::Candidate(data) => {
                if let Some(t) = transport.get() {
                    for candidate in &data.candidates {
                        if let Err(err) = t.borrow_mut().add_remote_candidate(
                            &candidate.candidate,
                            candidate.sdp_mid.as_deref(),
                            candidate.sdp_m_line_index,
                        ) {
                            {
                                let next_value = media_error_label(err);
                                last_error.revise(|value| *value = next_value);
                            };
                        }
                    }
                }
            }
            arkret_sdk::CallSignalData::Hangup(_) => {
                // Call Signal is not accepted roster state. In particular, one sender
                // exiting a focus migration must not close the shared SFU transport.
                let mut roster = participants.get();
                if let Some(sender) = roster.iter_mut().find(|peer| {
                    peer.actor_id == item.sender_actor
                        && peer.device_id.as_deref() == Some(item.sender_device.as_str())
                }) {
                    sender.speaking = false;
                    sender.screen_sharing = false;
                    participants.revise(|value| *value = roster);
                }
            }
            arkret_sdk::CallSignalData::Reject(data) => {
                if let Some(t) = transport.get() {
                    t.borrow_mut().close();
                }
                {
                    let next_value = CallStage::Ended;
                    stage.revise(|value| *value = next_value);
                };
                {
                    let next_value = format!("call ended: {}", data.reason.as_str());
                    status.revise(|value| *value = next_value);
                };
            }
            arkret_sdk::CallSignalData::MuteState(data) => {
                if data.changed_by == arkret_sdk::MuteChangedBy::Moderator {
                    {
                        let next_value =
                            "unsupported_feature: moderator force-mute is deferred in v1"
                                .to_owned();
                        last_error.revise(|value| *value = next_value);
                    };
                    continue;
                }
                apply_peer_state(&mut participants, &item);
            }
            arkret_sdk::CallSignalData::MediaState(_) | arkret_sdk::CallSignalData::Speaking(_) => {
                apply_peer_state(&mut participants, &item);
            }
            arkret_sdk::CallSignalData::Moderation(data) => {
                let target = data.target_actor_id.as_ref();
                let self_targeted = match data.action {
                    arkret_sdk::CallModerationAction::Kick => {
                        target.is_some_and(|target| {
                            crate::mls_api_helpers::local_account_actor_id(&actor)
                                .is_ok_and(|local| *target == local)
                        }) && data
                            .target_endpoint.as_ref().is_some_and(|target|matches!(target,arkret_wire::EndpointId::Device{device_id} if device_id.as_str()==device))
                    }
                    arkret_sdk::CallModerationAction::Ban => target.is_some_and(|target| {
                        crate::mls_api_helpers::local_account_actor_id(&actor)
                            .is_ok_and(|local| *target == local)
                    }),
                    arkret_sdk::CallModerationAction::EndForAll => true,
                };
                if self_targeted {
                    if let Some(t) = transport.get() {
                        t.borrow_mut().close();
                    }
                    {
                        let next_value = CallStage::Ended;
                        stage.revise(|value| *value = next_value);
                    };
                    {
                        let next_value = format!("removed by moderator ({:?})", data.action);
                        status.revise(|value| *value = next_value);
                    };
                } else if let Some(target) = target {
                    let mut roster = participants.get();
                    if apply_moderation_to_roster(
                        &mut roster,
                        data.action,
                        target,
                        data.target_endpoint.as_ref(),
                    ) {
                        participants.revise(|value| *value = roster);
                    }
                }
            }
            other => {
                tracing::debug!(
                    signal_kind = ?other.kind(),
                    "ignoring unhandled inbound call signal"
                );
            }
        }
    }

    if relay_after && let Some(t) = transport.get() {
        dispatch_signal_work(async move {
            if let Err(error) = relay_local_signals(
                &t,
                &base,
                &token.get(),
                &realm_id,
                &call_id,
                &actor,
                &device,
                call_seq,
                None,
                answer_media,
                &relay_store,
            )
            .await
            {
                last_error.revise(|value| *value = error);
            }
        });
    } else {
        // Keep `call_seq` mutable-captured even when no relay fires, so the
        // signature stays uniform; no-op otherwise.
        let _ = &mut call_seq;
    }
}

/// Apply a non-self `ak.call.signal` moderation action to the local roster view.
///
/// - `Kick` removes only the targeted `(actor_id, device_id)` endpoint so sibling devices of the
///   same account remain visible and active. A `Kick` without a device endpoint is ignored rather
///   than wiping all devices.
/// - `Ban` removes all endpoints belonging to `target_actor`.
pub(super) fn apply_moderation_to_roster(
    roster: &mut Vec<CallParticipantView>,
    action: arkret_sdk::CallModerationAction,
    target_actor: &arkret_sdk::ActorId,
    target_endpoint: Option<&arkret_wire::EndpointId>,
) -> bool {
    let target_str = target_actor.to_string();
    let before = roster.len();
    match action {
        arkret_sdk::CallModerationAction::Kick => {
            if let Some(arkret_wire::EndpointId::Device { device_id }) = target_endpoint {
                roster.retain(|p| {
                    !(p.actor_id == target_str
                        && p.device_id.as_deref() == Some(device_id.as_str()))
                });
            }
        }
        arkret_sdk::CallModerationAction::Ban => {
            roster.retain(|p| p.actor_id != target_str);
        }
        arkret_sdk::CallModerationAction::EndForAll => {}
    }
    roster.len() != before
}

/// Apply an inbound `mute_state` / `media_state` / `speaking` signal to the
/// sender's specific device tile (falling back to a device-less seed row).
pub(super) fn apply_peer_state_to_roster(
    roster: &mut [CallParticipantView],
    item: &CallSignalInboxItem,
) -> bool {
    let target = item.sender_actor.as_str();
    let sender_device = item.sender_device.as_str();
    let mut changed = false;
    for p in roster.iter_mut() {
        if p.actor_id != target {
            continue;
        }
        if let Some(device) = p.device_id.as_deref()
            && device != sender_device
        {
            continue;
        }
        match &item.signal {
            arkret_sdk::CallSignalData::MuteState(data) => {
                p.muted = data.audio_muted;
                changed = true;
            }
            arkret_sdk::CallSignalData::MediaState(data) => {
                if let Some(screen) = &data.screen {
                    p.screen_sharing = screen.enabled;
                    changed = true;
                }
            }
            arkret_sdk::CallSignalData::Speaking(data) => {
                p.speaking = data.speaking;
                changed = true;
            }
            _ => {}
        }
    }
    changed
}

/// Apply an inbound `mute_state` / `media_state` / `speaking` signal to the
/// sender's roster tile. The sender's actor id is `item.sender_actor`.
fn apply_peer_state(participants: &mut Cage<Vec<CallParticipantView>>, item: &CallSignalInboxItem) {
    let mut roster = participants.get();
    if apply_peer_state_to_roster(&mut roster, item) {
        participants.revise(|value| *value = roster);
    }
}

/// Fire-and-forget signal emit (non-SDP control signals).
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_async(
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    signal: arkret_sdk::CallSignalData,
    call_seq: Cage<u64>,
    state_store: crate::runtime::input::StateStoreHandle,
) {
    if call_id.trim().is_empty() || realm_id.trim().is_empty() {
        return;
    }
    let sequence = call_seq.get() + 1;
    {
        let next_value = sequence;
        call_seq.revise(|value| *value = next_value);
    };
    let (base, api_token, realm_id, call_id, actor, device) = (
        base.to_owned(),
        api_token.to_owned(),
        realm_id.to_owned(),
        call_id.to_owned(),
        actor.to_owned(),
        device.to_owned(),
    );
    dispatch_signal_work(async move {
        if let Err(error) = emit_signal(
            &base,
            &api_token,
            &realm_id,
            &call_id,
            &actor,
            &device,
            sequence,
            signal.clone(),
            &state_store,
        )
        .await
        {
            // Fire-and-forget by design (candidate / hangup / moderator
            // controls): the rail tolerates loss. A withdrawn scope capability
            // is still worth a trace so it is not mistaken for packet loss.
            tracing::warn!(%error, signal_kind = ?signal.kind(), "call signal was not sent");
        }
    });
}

/// Send a single `ak.call.signal` on the encrypted Signal rail.
///
/// The scope's accepted MLS key material is resolved here rather than passed
/// in: every caller would otherwise have to remember to fetch it, and a caller
/// that forgets produces a call that silently never signals. A scope with no
/// accepted group state has its Signal capability withdrawn (`signal.md` §3)
/// and v1 has no plaintext fallback, so this returns an error the call flow
/// surfaces instead of degrading. The accepted Seal the receiver resolves the
/// sender's live-send eligibility under is fetched by the submitter.
#[allow(clippy::too_many_arguments)]
pub(super) async fn emit_signal(
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    sequence: u64,
    signal: arkret_sdk::CallSignalData,
    state_store: &crate::runtime::input::StateStoreHandle,
) -> std::result::Result<(), String> {
    emit_targeted_signal(
        base,
        api_token,
        realm_id,
        call_id,
        actor,
        device,
        sequence,
        signal,
        None,
        state_store,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn emit_targeted_signal(
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    sequence: u64,
    signal: arkret_sdk::CallSignalData,
    recipients: Option<&std::collections::BTreeSet<arkret_sdk::AccountId>>,
    state_store: &crate::runtime::input::StateStoreHandle,
) -> std::result::Result<(), String> {
    let account = crate::presentation::require_current_context()
        .map_err(|error| error.to_string())?
        .active_account
        .get()
        .ok_or_else(|| "active account context is unavailable".to_owned())?;
    if account.principal_id().as_str() != actor.trim()
        || account.device_id.as_str() != device.trim()
    {
        return Err("call signal identity does not match the active account".to_owned());
    }
    let parent =
        crate::transport::media::call_scope::parent_scope(realm_id).map_err(|e| e.to_string())?;
    let call_id = arkret_sdk::CallId::new(call_id).map_err(|e| e.to_string())?;
    let scope_ref = match &signal {
        arkret_sdk::CallSignalData::Invite(_) | arkret_sdk::CallSignalData::Reject(_) => parent,
        _ => arkret_sdk::ScopeRef::call(parent, call_id.clone()).map_err(|e| e.to_string())?,
    };
    let material = state_store
        .read(|store| crate::signal::key_material_for_effective_scope(store, &scope_ref))
        .map_err(|error| error.to_string())?;
    let payload = crate::signal::SignalPayload::CallSignal {
        call_id,
        sequence,
        signal,
    };
    let authority = account.authority;
    let device = account.device_id;
    let material = material.clone();
    let state_store = state_store.clone();
    with_event_submitter(base, api_token.to_owned(), |sub| async move {
        if matches!(
            &payload,
            crate::signal::SignalPayload::CallSignal {
                signal: arkret_sdk::CallSignalData::Invite(_),
                ..
            }
        ) {
            sub.send_call_invitation(
                scope_ref,
                recipients.ok_or_else(|| {
                    anyhow::anyhow!("call invitation requires selected recipients")
                })?,
                &authority,
                &device,
                &material,
                &payload,
                &state_store,
            )
            .await
        } else {
            sub.send_scope_signal(
                scope_ref,
                &authority,
                &device,
                &material,
                &payload,
                &state_store,
            )
            .await
            .map(|_| ())
        }
    })
    .await
    .map(|_| ())
    .map_err(|err| err.display())
}

/// Emit a `reject` signal and tear down (decline path).
pub(super) fn spawn_reject(
    base: String,
    api_token: String,
    realm_id: String,
    call_id: String,
    actor: String,
    device: String,
    state_store: crate::runtime::input::StateStoreHandle,
) {
    dispatch_signal_work(async move {
        let Ok(reason) = arkret_sdk::NonEmptyString::new("declined") else {
            return;
        };
        let _ = emit_signal(
            &base,
            &api_token,
            &realm_id,
            &call_id,
            &actor,
            &device,
            1,
            arkret_sdk::CallSignalData::Reject(arkret_sdk::CallEndSignalData { reason }),
            &state_store,
        )
        .await;
    });
}

/// Hang up: emit `hangup`, close the transport, release media.
#[allow(clippy::too_many_arguments)]
pub(super) fn end_call(
    transport: &Cage<Option<SharedTransport>>,
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    call_seq: Cage<u64>,
    state_store: crate::runtime::input::StateStoreHandle,
) {
    if let Some(t) = transport.get().as_ref() {
        t.borrow_mut().close();
    }
    emit_async(
        base,
        api_token,
        realm_id,
        call_id,
        actor,
        device,
        arkret_sdk::CallSignalData::Hangup(arkret_sdk::CallHangupSignalData { reason: None }),
        call_seq,
        state_store,
    );
}

fn dispatch_signal_work(future: impl std::future::Future<Output = ()> + 'static) {
    if let Some(context) = crate::presentation::current_context() {
        super::task::call_task(context, None, future);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_actor(name: &str) -> arkret_sdk::ActorId {
        arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            format!("ak:did_core:web:{name}.example").parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ))
    }

    fn participant(actor: &arkret_sdk::ActorId, device: Option<&str>) -> CallParticipantView {
        CallParticipantView {
            actor_id: actor.to_string(),
            device_id: device.map(str::to_owned),
            display_name: "member".to_owned(),
            muted: false,
            speaking: false,
            screen_sharing: false,
        }
    }

    #[test]
    fn kick_removes_only_targeted_device_and_keeps_sibling_device_for_observer() {
        let alice = test_actor("alice");
        let bob = test_actor("bob");
        let a1 = "ak:device:01904100-0000-7000-8000-0000000000a1";
        let a2 = "ak:device:01904100-0000-7000-8000-0000000000a2";
        let b1 = "ak:device:01904100-0000-7000-8000-0000000000b1";
        let mut roster = vec![
            participant(&alice, Some(a1)),
            participant(&alice, Some(a2)),
            participant(&bob, Some(b1)),
        ];
        let endpoint_a1 = arkret_wire::EndpointId::Device {
            device_id: arkret_sdk::DeviceId::new(a1.to_owned()).unwrap(),
        };

        assert!(apply_moderation_to_roster(
            &mut roster,
            arkret_sdk::CallModerationAction::Kick,
            &alice,
            Some(&endpoint_a1),
        ));
        assert_eq!(roster.len(), 2);
        assert!(
            roster
                .iter()
                .any(|p| p.actor_id == alice.to_string() && p.device_id.as_deref() == Some(a2))
        );
        assert!(
            roster
                .iter()
                .any(|p| p.actor_id == bob.to_string() && p.device_id.as_deref() == Some(b1))
        );
        assert!(
            !roster
                .iter()
                .any(|p| p.actor_id == alice.to_string() && p.device_id.as_deref() == Some(a1))
        );
    }

    #[test]
    fn kick_without_target_endpoint_does_not_drop_any_device() {
        let alice = test_actor("alice");
        let mut roster = vec![
            participant(&alice, Some("ak:device:alice-1")),
            participant(&alice, Some("ak:device:alice-2")),
        ];
        assert!(!apply_moderation_to_roster(
            &mut roster,
            arkret_sdk::CallModerationAction::Kick,
            &alice,
            None,
        ));
        assert_eq!(roster.len(), 2);
    }

    #[test]
    fn ban_removes_all_devices_of_targeted_account() {
        let alice = test_actor("alice");
        let bob = test_actor("bob");
        let mut roster = vec![
            participant(&alice, Some("ak:device:alice-1")),
            participant(&alice, Some("ak:device:alice-2")),
            participant(&bob, Some("ak:device:bob-1")),
        ];
        assert!(apply_moderation_to_roster(
            &mut roster,
            arkret_sdk::CallModerationAction::Ban,
            &alice,
            None,
        ));
        assert_eq!(roster.len(), 1);
        assert_eq!(roster[0].actor_id, bob.to_string());
    }

    #[test]
    fn peer_state_signal_updates_only_sender_device() {
        let alice = test_actor("alice");
        let a1 = "ak:device:alice-1";
        let a2 = "ak:device:alice-2";
        let mut roster = vec![participant(&alice, Some(a1)), participant(&alice, Some(a2))];
        let item = CallSignalInboxItem {
            call_id: "ak:call:test".to_owned(),
            realm_id: "ak:realm:test".to_owned(),
            sender_actor: alice.to_string(),
            sender_device: a1.to_owned(),
            sequence: 1,
            signal: arkret_sdk::CallSignalData::MuteState(arkret_sdk::CallMuteStateSignalData {
                audio_muted: true,
                video_muted: false,
                changed_by: arkret_sdk::MuteChangedBy::SelfActor,
                target_actor_id: None,
                target_endpoint: None,
            }),
        };
        assert!(apply_peer_state_to_roster(&mut roster, &item));
        assert!(roster[0].muted);
        assert!(!roster[1].muted);
    }
}
