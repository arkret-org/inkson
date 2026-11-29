use std::cell::RefCell;
use std::rc::Rc;

use super::types::SharedTransport;
use crate::media::rtc::{JoinedMediaSession, MediaJoinRequest, PerSenderFrameKeys, RtcClientError};
use crate::rtc_transport::new_transport;
use crate::transport::auth::with_authed_api;

// ── Controller helpers ──────────────────────────────────────────────────

/// Run the media join and wrap the resulting transport in shared state.
///
/// `realm_mls_checkpoint` is this device's persisted MLS snapshot for the
/// call's realm, read by the caller (and the store read-guard dropped)
/// before this async fn runs so the snapshot restore never holds a `Signal`
/// guard across an `.await`. It is `None` when the realm has not synced an
/// MLS group on this device, which makes the SFrame key derivation fail
/// closed.
pub(super) async fn join_and_build_transport(
    base: &str,
    api_token: &str,
    join: &MediaJoinRequest,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    realm_mls_checkpoint: Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
) -> Result<(JoinedMediaSession, SharedTransport, Rc<PerSenderFrameKeys>), RtcClientError> {
    let (session, per_sender_keys) = join_via_api(
        base,
        api_token,
        join,
        authority,
        device,
        realm_mls_checkpoint,
    )
    .await?;
    let transport = new_transport(&session);
    Ok((
        session,
        Rc::new(RefCell::new(transport)),
        Rc::new(per_sender_keys),
    ))
}

/// Build an authed API client and run `join_call_media`. The MLS exporter
/// is the realm's live, synchronised MLS group restored from this device's
/// persisted snapshot (the same group the message E2EE path uses), so the
/// SFrame exporter secret matches every other member's. When the realm has
/// not synced an MLS group on this device yet, the exporter construction
/// fails closed (`e2ee_key_source_unauthorised`) instead of fabricating an
/// isolated group.
///
/// This path is platform-uniform: the browser (wasm) build links the same SDK
/// MLS stack the chat/reaction send path already uses to restore the group and
/// read its epoch exporter secret, so the web call surface derives the SFrame
/// keyprovider seed in-process from the realm's real exporter secret — never a
/// self-minted key and never a backend bridge. A realm with no synced snapshot
/// on this device still fails closed on every platform.
async fn join_via_api(
    base: &str,
    api_token: &str,
    join: &MediaJoinRequest,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    realm_mls_checkpoint: Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
) -> Result<(JoinedMediaSession, PerSenderFrameKeys), RtcClientError> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let exporter = crate::media::rtc::RealmMlsExporter::for_realm(
        realm_mls_checkpoint,
        secure_store.as_ref(),
        authority,
        device,
    )?;
    // Bind the SFrame frame key to the realm group's real MLS epoch instead
    // of the hard-coded `0` the dialer seeds the request with, so the key
    // rotates with the group epoch.
    let mut join = join.clone();
    join.epoch_id = exporter.epoch();
    let api = crate::transport::auth::authed_api_ready(base, api_token.to_owned())
        .await
        .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
    let session = crate::media::rtc::join_call_media(&api, &join, &exporter).await?;
    // Retain the live MLS exporter (and the leg's static SFrame context) so the
    // transport can recompute every remote sender's frame key on
    // ParticipantConnected (§8.1). Building the deriver here keeps the exporter
    // alive past the local-key derivation instead of dropping it.
    let realm_id = arkret_sdk::RealmId::new(join.realm_id.clone())
        .map_err(|_| RtcClientError::FocusMismatch)?;
    let call_id =
        arkret_sdk::CallId::new(join.call_id.clone()).map_err(|_| RtcClientError::FocusMismatch)?;
    let per_sender_keys = PerSenderFrameKeys::new(
        exporter,
        realm_id,
        call_id.clone(),
        session.focus_id.clone(),
        session.epoch_id,
    );
    Ok((session, per_sender_keys))
}

/// Wait for the platform adapter to finish key installation and media publication.
pub(super) async fn wait_for_media(transport: &SharedTransport) -> Result<(), RtcClientError> {
    use crate::rtc_transport::TransportState;
    for _ in 0..480 {
        match transport.borrow().state() {
            TransportState::Connected => return Ok(()),
            TransportState::Failed | TransportState::Closed => {
                return Err(RtcClientError::FocusUnavailableForClient);
            }
            _ => {}
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
    }
    Err(RtcClientError::FocusUnavailableForClient)
}

/// Install the SFrame key and start local capture on a freshly built
/// transport.
///
/// Returns the transport's error when the keyprovider seed cannot be
/// installed or capture cannot start. The browser waits for the captured tracks
/// before creating the invitation SDP.
pub(super) fn install_and_capture(
    transport: &SharedTransport,
    session: &JoinedMediaSession,
) -> Result<(), RtcClientError> {
    let mut t = transport.borrow_mut();
    // §8.1: the local key is sender-bound, installed under our own identity.
    t.install_frame_key(&session.participant_id, &session.frame_key)?;
    t.start_local_capture()?;
    Ok(())
}

/// Read the receiver's own Station after Accept. A ringing panel may still
/// hold the snapshot from before the caller committed its SFU focus.
pub(super) async fn incoming_call_focus(
    base: &str,
    realm: &str,
    call: &str,
) -> anyhow::Result<(
    Option<arkret_sdk::CallFocus>,
    Vec<arkret_sdk::CallParticipant>,
)> {
    let http = crate::identity::session_refresh::provide_authenticated_sdk_client(base).await?;
    let own = crate::transport::own_station_results::client_for_http(&http).await?;
    let realm = arkret_sdk::RealmId::new(realm.to_owned())?;
    let call = arkret_sdk::CallId::new(call.to_owned())?;
    let response = own.snapshot_head(&realm).await?;
    garth::own_station_results::consume_bound_snapshot(&response, &realm)?;
    let view = crate::current_projection::RealmCurrentView::new(
        realm.as_str(),
        response.value()?.current_state_entries.clone(),
        true,
    )?;
    Ok((
        view.call_focus(&call)?,
        view.call_roster(&call)?
            .ok_or_else(|| anyhow::anyhow!("Call roster is unavailable"))?,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FocusChange {
    Start,
    Join,
    Activate,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn submit_call_state_participant(
    base: &str,
    api_token: &str,
    realm_id: &str,
    call_id: &str,
    actor: &str,
    device: &str,
    change: FocusChange,
    session: &JoinedMediaSession,
) -> Result<(), String> {
    let call_id = arkret_sdk::CallId::new(call_id.to_owned()).map_err(|err| err.to_string())?;
    let authenticated_actor =
        crate::mls_api_helpers::local_account_actor_id(actor).map_err(|err| err.to_string())?;
    if session.actor_id != authenticated_actor
        || session.device_id != device
        || session.realm_id != realm_id
        || session.call_id != call_id.as_str()
    {
        return Err("call participant session differs from the authenticated leg".to_owned());
    }
    use arkret_sdk::CallLifecycleState::{Active, Connecting, Ringing};
    let state_transition = match change {
        FocusChange::Start => Some((Ringing, Connecting)),
        FocusChange::Activate => Some((Connecting, Active)),
        FocusChange::Join => None,
    }
    .map(|(from, to)| arkret_sdk::CallStateTransition {
        from,
        to,
        failure_reason_code: None,
    });
    let (focus, roster_delta) = if change != FocusChange::Activate {
        let binding = &session.participant_binding;
        let participant_binding = binding.clone();
        let participant = arkret_sdk::CallParticipant {
            answer_invitation: None,
            actor_id: session.actor_id.clone(),
            device_id: session.device_id.clone(),
            joined_at: None,
            foci_preferred: Some(vec![session.focus_id.clone()]),
            participant_id: Some(session.participant_id.clone()),
            participant_binding: Some(participant_binding),
            focus_id: Some(session.focus_id.clone()),
            media: Some(arkret_sdk::CallParticipantMedia {
                audio: Some(session.desired_media.audio),
                video: Some(session.desired_media.video),
                screen: Some(session.desired_media.screen),
            }),
        };
        (
            (change == FocusChange::Start).then_some(arkret_sdk::CallFocus {
                mode: arkret_models_collaboration::events_payloads::call::CallMode::Sfu,
                session_focus: Some(
                    arkret_sdk::NonEmptyString::new(session.focus_id.clone())
                        .map_err(|err| err.to_string())?,
                ),
            }),
            Some(arkret_sdk::CallRosterDelta::Join { participant }),
        )
    } else {
        (None, None)
    };
    let payload = arkret_sdk::CallStatePayload {
        call_id: call_id.clone(),
        state_transition,
        focus,
        recording_transition: None,
        transcript_transition: None,
        roster_delta,
        moderation_delta: None,
        mute_override: None,
    };
    submit_call_payload(base, api_token, realm_id, actor, payload)
        .await
        .map(|_| ())
}

pub(super) async fn submit_peer_leg(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    answer: Option<arkret_sdk::CallAnswerInvitation>,
) -> Result<arkret_sdk::RealmCommitId, String> {
    use arkret_sdk::CallLifecycleState::{Connecting, Ringing};
    let originating = answer.is_none();
    let participant = arkret_sdk::CallParticipant {
        actor_id: arkret_sdk::ActorId::account(join.account_id.clone()),
        device_id: join.device_id.clone(),
        joined_at: None,
        focus_id: None,
        foci_preferred: None,
        participant_binding: None,
        participant_id: None,
        media: Some(arkret_sdk::CallParticipantMedia {
            audio: Some(join.desired_media.audio),
            video: Some(join.desired_media.video),
            screen: Some(join.desired_media.screen),
        }),
        answer_invitation: answer,
    };
    let payload = arkret_sdk::CallStatePayload {
        call_id: arkret_sdk::CallId::new(join.call_id.clone()).map_err(|e| e.to_string())?,
        state_transition: originating.then_some(arkret_sdk::CallStateTransition {
            from: Ringing,
            to: Connecting,
            failure_reason_code: None,
        }),
        focus: originating.then_some(arkret_sdk::CallFocus {
            mode: arkret_sdk::CallMode::P2p,
            session_focus: None,
        }),
        roster_delta: Some(arkret_sdk::CallRosterDelta::Join { participant }),
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
        mute_override: None,
    };
    submit_call_payload(base, token, &join.realm_id, &join.actor_id, payload).await
}

pub(super) async fn peer_transport(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
) -> Result<(SharedTransport, arkret_signatures::media::IceConfig), String> {
    let ice = read_peer_ice(base, token, join).await?;
    let transport = crate::rtc_transport::new_peer_transport(&ice, join.desired_media)
        .map_err(media_error_label)?;
    Ok((Rc::new(RefCell::new(transport)), ice))
}

async fn read_peer_ice(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
) -> Result<arkret_signatures::media::IceConfig, String> {
    let api = crate::transport::auth::authed_api_ready(base, token.to_owned())
        .await
        .map_err(|e| e.to_string())?;
    crate::media::rtc::home_ice_config(&api, join, arkret_sdk::MediaIceMode::P2p)
        .await
        .map_err(media_error_label)
}

pub(super) async fn renew_sfu_credentials(
    transport: &SharedTransport,
    mut session: JoinedMediaSession,
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
) -> Result<(), String> {
    let mut request = join.clone();
    request.join_context = Some(arkret_sdk::CallMediaJoinContext::Refresh(
        arkret_sdk::CallRefreshJoinContext {
            kind: arkret_sdk::CallRefreshJoinKind::Refresh,
            participant_id: session.participant_id.clone(),
        },
    ));
    loop {
        let remaining = (session.participant_binding.expires_at - chrono::Utc::now())
            .num_seconds()
            .max(1) as u64;
        let ice = &session.ice_config;
        let delay = ice_delay(ice, ice.refresh_lead_seconds.max(ice.ttl_seconds / 4))
            .min(remaining * 3 / 4)
            .max(1);
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(delay)).await;
        if transport.borrow().state() == crate::rtc_transport::TransportState::Closed {
            return Ok(());
        }
        let api = crate::transport::auth::authed_api_ready(base, token.to_owned())
            .await
            .map_err(|e| e.to_string())?;
        request.verified_media_bindings = crate::media::service_route::evaluate_media_routes(
            base,
            &request.realm_id,
            &request.media_service_ids,
        )
        .await
        .map_err(|e| e.to_string())?;
        let (outcome, backend_token) =
            crate::media::rtc::exchange_focus_credentials(&api, &request)
                .await
                .map_err(media_error_label)?;
        if outcome.participant_id != session.participant_id
            || outcome.connect_url != session.connect_url
        {
            return Err(
                "renewed credentials differ from the established participant or focus".into(),
            );
        }
        session.ice_config =
            crate::media::rtc::home_ice_config(&api, &request, arkret_sdk::MediaIceMode::Sfu)
                .await
                .map_err(media_error_label)?;
        if transport.borrow().state() == crate::rtc_transport::TransportState::Closed {
            return Ok(());
        }
        session.participant_binding = outcome.participant_binding;
        session.backend_token = backend_token;
        submit_call_state_participant(
            base,
            token,
            &request.realm_id,
            &request.call_id,
            &request.actor_id,
            &request.device_id,
            FocusChange::Join,
            &session,
        )
        .await?;
        let refresh = transport.borrow_mut().update_sfu_credentials(&session);
        refresh.await.map_err(media_error_label)?;
    }
}

fn ice_delay(ice: &arkret_signatures::media::IceConfig, lead: u32) -> u64 {
    let refresh_at =
        ice.issued_at + chrono::Duration::seconds(i64::from(ice.ttl_seconds.saturating_sub(lead)));
    (refresh_at - chrono::Utc::now()).num_seconds().max(0) as u64
}

pub(super) async fn renew_peer_ice(
    transport: &SharedTransport,
    mut ice: arkret_signatures::media::IceConfig,
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    seq: glory::prelude::Cage<u64>,
    store: &crate::runtime::input::StateStoreHandle,
) -> Result<(), String> {
    loop {
        let lead = ice.refresh_lead_seconds.max(ice.ttl_seconds / 4);

        let delay = ice_delay(&ice, lead);
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(delay.max(1))).await;
        if transport.borrow().state() == crate::rtc_transport::TransportState::Closed {
            return Ok(());
        }
        ice = read_peer_ice(base, token, join).await?;
        if transport.borrow().state() == crate::rtc_transport::TransportState::Closed {
            return Ok(());
        }
        transport
            .borrow_mut()
            .update_peer_ice(&ice)
            .map_err(media_error_label)?;
        super::signaling::relay_local_signals(
            transport,
            base,
            token,
            &join.realm_id,
            &join.call_id,
            &join.actor_id,
            &join.device_id,
            seq,
            None,
            None,
            store,
        )
        .await?;
    }
}

/// A completed handshake activates the Call. When setup fails after admission,
/// withdraw only the leg admitted at this exact roster revision.
pub(super) async fn finish_peer_answer(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    failed_join: Option<arkret_sdk::RealmCommitId>,
) -> Result<(), String> {
    let state_transition = failed_join
        .is_none()
        .then_some(arkret_sdk::CallStateTransition {
            from: arkret_sdk::CallLifecycleState::Connecting,
            to: arkret_sdk::CallLifecycleState::Active,
            failure_reason_code: None,
        });
    let roster_delta = failed_join.map(|expected_commit_id| arkret_sdk::CallRosterDelta::Leave {
        actor_id: arkret_sdk::ActorId::account(join.account_id.clone()),
        device_id: join.device_id.clone(),
        expected_commit_id,
    });
    let payload = arkret_sdk::CallStatePayload {
        call_id: arkret_sdk::CallId::new(join.call_id.clone()).map_err(|e| e.to_string())?,
        state_transition,
        roster_delta,
        focus: None,
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
        mute_override: None,
    };
    submit_call_payload(base, token, &join.realm_id, &join.actor_id, payload)
        .await
        .map(|_| ())
}

async fn submit_call_payload(
    base: &str,
    api_token: &str,
    realm_id: &str,
    actor: &str,
    payload: arkret_sdk::CallStatePayload,
) -> Result<arkret_sdk::RealmCommitId, String> {
    let call_id = payload.call_id.clone();
    payload.validate().map_err(str::to_owned)?;
    let op = crate::operation::TypedOperationBuilder::new::<arkret_sdk::event_spec::CallState>(
        realm_id, actor, payload,
    )
    .target_ref(call_id.as_str())
    .build_sdk_event("inkson")
    .map_err(|err| err.to_string())?;
    with_authed_api(base, api_token.to_owned(), move |api| async move {
        let accepted = api.event_submitter()?.submit_sdk_event(&op).await?;
        accepted
            .commit
            .filter(|c| c.event_ref.as_str() == accepted.event_id)
            .map(|c| c.commit_id)
            .ok_or_else(|| anyhow::anyhow!("Call roster submission has no accepted Commit"))
    })
    .await
    .map_err(|err| err.display())
}

pub(super) fn media_error_label(err: RtcClientError) -> String {
    format!("call failed: {} ({})", err.as_wire(), err.i18n_key())
}
