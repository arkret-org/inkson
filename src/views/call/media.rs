use std::cell::RefCell;
use std::rc::Rc;

use super::types::{CallStage, SharedTransport};
use crate::media::rtc::{
    JoinedMediaSession, MediaJoinRequest, PerSenderFrameKeys, RtcClientError,
    VerifiedFocusCredentials,
};
use crate::rtc_transport::new_transport;
use crate::runtime::input::StateStoreHandle;
use crate::transport::auth::with_authed_api;

// ── Controller helpers ──────────────────────────────────────────────────

/// Wait for the accepted roster and local call group before installing media.
pub(super) async fn join_and_build_transport(
    base: &str,
    api_token: &str,
    join: &mut MediaJoinRequest,
    store: &StateStoreHandle,
    credentials: VerifiedFocusCredentials,
    plaintext_confirmed: bool,
) -> Result<(JoinedMediaSession, SharedTransport, Rc<PerSenderFrameKeys>), RtcClientError> {
    let device = arkret_sdk::DeviceId::new(join.device_id.clone())
        .map_err(|_| RtcClientError::FocusMismatch)?;
    let mut installed = None;
    for _ in 0..240 {
        if credentials.outcome.expires_at <= arkret_canonical::Timestamp::now() {
            return Err(RtcClientError::ParticipantBindingInvalid);
        }
        installed = store.read(|state| {
            let matched =
                super::projection::call_roster_participants(state, &join.realm_id, &join.call_id)
                    .ok()??
                    .iter()
                    .any(|p| {
                        p.actor_id == credentials.outcome.actor_id
                            && p.endpoint == credentials.outcome.endpoint
                            && p.participant_id.as_ref()
                                == Some(&credentials.outcome.participant_id)
                            && p.participant_binding.as_ref()
                                == Some(&credentials.outcome.participant_binding)
                    });
            if !matched {
                return None;
            }
            let evidence = super::projection::media_governance_evidence(
                state,
                &join.realm_id,
                &join.call_id,
                &join.device_id,
                plaintext_confirmed,
            )?;
            let checkpoint =
                crate::media::rtc::call_checkpoint(state, &join.realm_id, &join.call_id)?;
            Some((evidence, checkpoint))
        });
        if installed.is_some() {
            break;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
    }
    let (evidence, checkpoint) = installed.ok_or(RtcClientError::E2eeKeySourceUnauthorised)?;
    join.media_service_decryption_requested = evidence.media_service_decrypts_enabled();
    join.governance_evidence = Some(evidence);
    let (session, per_sender_keys) = join_via_api(
        base,
        api_token,
        join,
        &join.account_id,
        &device,
        Some(checkpoint),
        Some(credentials),
    )
    .await?;
    let transport = new_transport(&session);
    Ok((
        session,
        Rc::new(RefCell::new(transport)),
        Rc::new(per_sender_keys),
    ))
}

/// Restore the installed call-specific checkpoint for SFrame derivation.
async fn join_via_api(
    base: &str,
    api_token: &str,
    join: &MediaJoinRequest,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    call_mls_checkpoint: Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
    credentials: Option<VerifiedFocusCredentials>,
) -> Result<(JoinedMediaSession, PerSenderFrameKeys), RtcClientError> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let exporter = crate::media::rtc::CallMlsExporter::for_call(
        call_mls_checkpoint,
        secure_store.as_ref(),
        authority,
        device,
    )?;
    // Bind the SFrame frame key to the call group's real MLS epoch instead
    // of the hard-coded `0` the dialer seeds the request with, so the key
    // rotates with the group epoch.
    let mut join = join.clone();
    join.epoch_id = exporter.epoch();
    let api = crate::transport::auth::authed_api_ready(base, api_token.to_owned())
        .await
        .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
    let session = match credentials {
        Some(credentials) => {
            crate::media::rtc::install_focus_media(&api, &join, &exporter, credentials).await?
        }
        None => crate::media::rtc::join_call_media(&api, &join, &exporter).await?,
    };
    // Retain the live MLS exporter (and the leg's static SFrame context) so the
    // transport can recompute every remote sender's frame key on
    // ParticipantConnected (§8.1). Building the deriver here keeps the exporter
    // alive past the local-key derivation instead of dropping it.
    let parent = crate::transport::media::call_scope::parent_scope(&join.realm_id)
        .map_err(|_| RtcClientError::FocusMismatch)?;
    let call_id =
        arkret_sdk::CallId::new(join.call_id.clone()).map_err(|_| RtcClientError::FocusMismatch)?;
    let per_sender_keys = PerSenderFrameKeys::new(
        exporter,
        parent,
        call_id.clone(),
        session.focus_id.clone(),
        session.epoch_id,
    );
    Ok((session, per_sender_keys))
}

/// Wait for the platform adapter to finish key installation and media publication.
pub(super) async fn wait_for_media(transport: &SharedTransport) -> Result<(), RtcClientError> {
    wait_for_media_state(|| transport.borrow().state()).await
}

async fn wait_for_media_state(
    state: impl Fn() -> crate::rtc_transport::TransportState,
) -> Result<(), RtcClientError> {
    use crate::rtc_transport::TransportState;
    for _ in 0..480 {
        match state() {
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
    t.install_frame_key(
        &session.participant_id,
        session.epoch_id,
        &session.frame_key,
    )?;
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
    arkret_sdk::CallLifecycleState,
)> {
    let http = crate::identity::session_refresh::provide_authenticated_sdk_client(base).await?;
    let own = crate::transport::own_station_results::client_for_http(&http).await?;
    let call = arkret_sdk::CallId::new(call.to_owned())?;
    let scope = crate::transport::media::call_scope::parent_scope(realm)?;
    let account = own.session()?.account_id().clone();
    crate::transport::media::call_scope::require_call_origin(&own, &scope, &call, &account).await?;
    let stream = arkret_sdk::StreamRef::from_scope(&scope, None)?;
    let response = own.snapshot_head(&stream).await?;
    garth::own_station_results::consume_bound_snapshot(&response, response.request())?;
    let view = crate::current_projection::CallCurrentView::new(
        scope,
        response.value()?.current_state_entries.clone(),
    )?;
    let lifecycle = view.entries.iter().find_map(|row|{
        let arkret_wire::CurrentState::Value{selector,value,..}=row;
        if !matches!(selector,arkret_wire::CurrentSelector::CallState{call_id} if call_id==&call){return None;}
        serde_json::from_value::<arkret_sdk::CallStateCurrentValue>(value.clone()).ok()
    }).ok_or_else(||anyhow::anyhow!("Call state is unavailable"))?;
    lifecycle.validate().map_err(anyhow::Error::msg)?;
    Ok((
        view.call_focus(&call)?,
        view.call_roster(&call)?
            .ok_or_else(|| anyhow::anyhow!("Call roster is unavailable"))?,
        lifecycle.to,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FocusChange {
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
) -> Result<arkret_sdk::StreamCommitId, String> {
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
    use arkret_sdk::CallLifecycleState::{Active, Connecting};
    let state_transition = match change {
        FocusChange::Activate => Some((Connecting, Active)),
        FocusChange::Join => None,
    }
    .map(|(from, to)| arkret_sdk::CallStateTransition {
        from,
        to,
        failure_reason_code: None,
        timeout_basis: None,
    });
    let (focus, roster_delta) = if change != FocusChange::Activate {
        let binding = &session.participant_binding;
        let participant_binding = binding.clone();
        let participant = arkret_sdk::CallParticipant {
            answer_invitation: None,
            actor_id: session.actor_id.clone(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: arkret_sdk::DeviceId::new(session.device_id.clone())
                    .map_err(|e| e.to_string())?,
            },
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
            None,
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
    };
    submit_call_payload(base, api_token, realm_id, actor, payload).await
}

pub(super) enum FocusAdmission {
    Origin,
    Invitation {
        proof: arkret_sdk::CallAnswerInvitation,
        first: bool,
    },
    Existing,
}

/// The binding authorizes the roster write that precedes the call group.
pub(super) async fn admit_focus_leg(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    admission: FocusAdmission,
) -> Result<(VerifiedFocusCredentials, arkret_sdk::StreamCommitId), String> {
    let api = crate::transport::auth::authed_api_ready(base, token.to_owned())
        .await
        .map_err(|e| e.to_string())?;
    let credentials = crate::media::rtc::exchange_focus_credentials(&api, join)
        .await
        .map_err(media_error_label)?;
    let outcome = &credentials.outcome;
    let (focus, state_transition, answer_invitation) = match admission {
        FocusAdmission::Origin => (
            Some(arkret_sdk::CallFocus {
                mode: arkret_sdk::CallMode::Sfu,
                session_focus: Some(
                    arkret_sdk::NonEmptyString::new(join.focus_id.clone())
                        .map_err(|e| e.to_string())?,
                ),
            }),
            None,
            None,
        ),
        FocusAdmission::Invitation { proof, first } => (
            None,
            first.then_some(arkret_sdk::CallStateTransition {
                from: arkret_sdk::CallLifecycleState::Ringing,
                to: arkret_sdk::CallLifecycleState::Connecting,
                timeout_basis: None,
                failure_reason_code: None,
            }),
            Some(proof),
        ),
        FocusAdmission::Existing => (None, None, None),
    };
    let participant = arkret_sdk::CallParticipant {
        answer_invitation,
        actor_id: outcome.actor_id.clone(),
        endpoint: outcome.endpoint.clone(),
        joined_at: None,
        foci_preferred: Some(vec![outcome.focus_id.clone()]),
        participant_id: Some(outcome.participant_id.clone()),
        participant_binding: Some(outcome.participant_binding.clone()),
        focus_id: Some(outcome.focus_id.clone()),
        media: Some(arkret_sdk::CallParticipantMedia {
            audio: Some(join.desired_media.audio),
            video: Some(join.desired_media.video),
            screen: Some(join.desired_media.screen),
        }),
    };
    let payload = arkret_sdk::CallStatePayload {
        call_id: outcome.call_id.clone(),
        focus,
        state_transition,
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
        roster_delta: Some(arkret_sdk::CallRosterDelta::Join { participant }),
    };
    let receipt = submit_call_payload(base, token, &join.realm_id, &join.actor_id, payload).await?;
    Ok((credentials, receipt))
}

pub(super) async fn submit_peer_leg(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    answer: Option<arkret_sdk::CallAnswerInvitation>,
) -> Result<arkret_sdk::StreamCommitId, String> {
    use arkret_sdk::CallLifecycleState::{Connecting, Ringing};
    let originating = answer.is_none();
    let participant = arkret_sdk::CallParticipant {
        actor_id: arkret_sdk::ActorId::account(join.account_id.clone()),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: arkret_sdk::DeviceId::new(join.device_id.clone())
                .map_err(|e| e.to_string())?,
        },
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
        state_transition: (!originating).then_some(arkret_sdk::CallStateTransition {
            from: Ringing,
            to: Connecting,
            failure_reason_code: None,
            timeout_basis: None,
        }),
        focus: originating.then_some(arkret_sdk::CallFocus {
            mode: arkret_sdk::CallMode::P2p,
            session_focus: None,
        }),
        roster_delta: Some(arkret_sdk::CallRosterDelta::Join { participant }),
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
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

pub(super) struct SfuMediaControls {
    pub active_call: glory::prelude::Cage<String>,
    pub stage: glory::prelude::Cage<CallStage>,
    pub status: glory::prelude::Cage<String>,
    pub mic_muted: glory::prelude::Cage<bool>,
    pub camera_on: glory::prelude::Cage<bool>,
    pub screen_sharing: glory::prelude::Cage<bool>,
}

impl SfuMediaControls {
    pub(super) fn pause(&self, transport: &SharedTransport, status: &str) {
        let mut guard = transport.borrow_mut();
        guard.close();
        drop(guard);
        self.status.revise(|value| *value = status.to_owned());
        self.screen_sharing.revise(|value| *value = false);
    }

    pub(super) fn attach_recovered(
        &self,
        transport: &SharedTransport,
        mut replacement: Box<dyn crate::rtc_transport::MediaTransport>,
        session: &JoinedMediaSession,
    ) -> Result<(), RtcClientError> {
        if let Err(err) = replacement
            .set_audio_muted(!session.desired_media.audio || self.mic_muted.get())
            .and_then(|_| {
                replacement.set_video_muted(!session.desired_media.video || !self.camera_on.get())
            })
        {
            replacement.close();
            return Err(err);
        }
        *transport.borrow_mut() = replacement;
        self.status.revise(|value| *value = "connected".to_owned());
        Ok(())
    }
}

type ExcludedEndpoint = (arkret_sdk::ActorId, Option<String>);

pub(super) async fn connect_recovered_sfu(
    transport: &SharedTransport,
    controls: &SfuMediaControls,
    next: &JoinedMediaSession,
    configure: impl FnOnce(&mut dyn crate::rtc_transport::MediaTransport),
    still_authorized: impl Fn() -> bool,
) -> Result<bool, RtcClientError> {
    use crate::rtc_transport::TransportState;
    if !still_authorized() {
        return Ok(false);
    }
    let mut capture = next.clone();
    capture.desired_media.audio = false;
    capture.desired_media.video = false;
    capture.desired_media.screen = false;
    let mut replacement = new_transport(&capture);
    replacement.install_frame_key(&next.participant_id, next.epoch_id, &next.frame_key)?;
    configure(replacement.as_mut());
    replacement.connect_sfu(next)?;
    // The panel retains the closed transport until the accepted cut is
    // rechecked after connection. Controls cannot publish on this candidate.
    let connection = wait_for_media_state(|| {
        if still_authorized() {
            replacement.state()
        } else {
            TransportState::Closed
        }
    })
    .await;
    if !still_authorized() {
        replacement.close();
        return Ok(false);
    }
    if let Err(err) = connection {
        replacement.close();
        return Err(err);
    }
    controls.attach_recovered(transport, replacement, next)?;
    Ok(true)
}

pub(super) fn prepare_sfu_epoch_change(
    transport: &SharedTransport,
    controls: &SfuMediaControls,
    paused: &mut bool,
    installed_epoch: u64,
    candidate_epoch: u64,
    authorization_covered: bool,
    pending_exclusion: bool,
) -> bool {
    let needs_epoch =
        candidate_epoch != installed_epoch || !authorization_covered || pending_exclusion;
    if needs_epoch && !*paused {
        controls.pause(transport, "waiting for a verified MLS epoch");
        *paused = true;
    }
    *paused && authorization_covered && (!needs_epoch || candidate_epoch > installed_epoch)
}

struct CallMediaEpochCut {
    group: arkret_wire::MlsGroupValue,
    authorization_revisions: Vec<arkret_wire::StreamCommitId>,
    roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue,
    scope_members: std::collections::BTreeSet<arkret_sdk::ActorId>,
}

impl CallMediaEpochCut {
    fn authority(&self) -> garth::call_media_lease::RefreshAuthority<'_> {
        garth::call_media_lease::RefreshAuthority {
            group: &self.group,
            revisions: &self.authorization_revisions,
            members: &self.scope_members,
        }
    }

    fn accepted_join(
        &self,
        session: &JoinedMediaSession,
        expected: &arkret_wire::StreamCommitId,
    ) -> Option<&arkret_wire::StreamCommitId> {
        self.roster
            .entries
            .iter()
            .find(|entry| {
                &entry.source_commit.commit_id == expected
                    && roster_entry_matches(&entry.value, session)
            })
            .map(|entry| &entry.source_commit.commit_id)
    }
}

fn roster_entry_matches(delta: &arkret_sdk::CallRosterDelta, session: &JoinedMediaSession) -> bool {
    matches!(delta, arkret_sdk::CallRosterDelta::Join { participant }
        if participant.actor_id == session.actor_id && matches!(&participant.endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str()==session.device_id)
        && participant.participant_id.as_deref() == Some(session.participant_id.as_str())
        && participant.focus_id.as_deref() == Some(session.focus_id.as_str()))
}

fn call_media_epoch_cut(
    store: &crate::state::LocalStateStore,
    session: &JoinedMediaSession,
) -> Option<CallMediaEpochCut> {
    use arkret_wire::{CurrentSelector, CurrentState};

    let view = store.call_product_view(&session.realm_id)?;
    let scope = view.scope.clone();
    let call_id = arkret_sdk::CallId::new(session.call_id.clone()).ok()?;
    let group = crate::current_projection::current_mls_group(
        &view.entries,
        &crate::media::rtc::call_scope(&session.realm_id, &session.call_id)?,
    )?;
    let focus = view.call_focus(&call_id).ok()??;
    if focus.session_focus.as_ref()?.as_str() != session.focus_id {
        return None;
    }
    let roster = view.call_roster_current(&call_id).ok()??;
    let scope_members = view
        .complete_joined_members_for_call(&scope, &call_id)
        .ok()??;
    if !scope_members.contains(&session.actor_id)
        || !roster
            .entries
            .iter()
            .any(|entry| roster_entry_matches(&entry.value, session))
    {
        return None;
    }
    let mut authorization_revisions = Vec::new();
    for CurrentState::Value {
        selector,
        revision,
        value,
        ..
    } in &view.entries
    {
        if matches!(selector,
            CurrentSelector::CallState { call_id: id }
            | CurrentSelector::CallFocus { call_id: id }
            | CurrentSelector::CallModeration { call_id: id } if id == &call_id)
            || matches!(
                selector,
                CurrentSelector::RealmMediaService | CurrentSelector::RealmPolicyBundle
            )
        {
            if matches!(selector, CurrentSelector::CallState { .. })
                && !matches!(
                    serde_json::from_value::<arkret_sdk::CallStateCurrentValue>(value.clone())
                        .ok()?
                        .to,
                    arkret_sdk::CallLifecycleState::Connecting
                        | arkret_sdk::CallLifecycleState::Active
                )
            {
                return None;
            }
            authorization_revisions.push(revision.commit_id.clone());
        }
    }
    authorization_revisions.sort_unstable();
    Some(CallMediaEpochCut {
        group,
        authorization_revisions,
        roster,
        scope_members,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn renew_sfu_credentials(
    transport: &SharedTransport,
    mut session: JoinedMediaSession,
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    store: &crate::runtime::input::StateStoreHandle,
    leg: &MediaLeg,
    controls: &SfuMediaControls,
) -> Result<(), String> {
    // The transport already owns its installed key. Retain only the lease
    // metadata during renewal, including while the closed leg waits for sync.
    use zeroize::Zeroize as _;
    session.frame_key.zeroize();
    let mut request = join.clone();
    request.join_context = Some(arkret_sdk::CallMediaJoinContext::Refresh(
        arkret_sdk::CallRefreshJoinContext {
            kind: arkret_sdk::CallRefreshJoinKind::Refresh,
            participant_id: session.participant_id.clone(),
        },
    ));
    let mut renew_at = next_sfu_renewal(&session);
    let mut rotation = crate::mls::call::CallRotation::default();
    let mut previous = store.read(|store| call_media_epoch_cut(store, &session));
    let mut exclusions = Vec::<ExcludedEndpoint>::new();
    let mut paused = false;
    let still_active = || {
        leg.live()
            && controls.active_call.get() == join.call_id
            && controls.stage.get() != CallStage::Ended
    };
    loop {
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
        if !still_active() {
            return Ok(());
        }
        if !paused
            && matches!(
                transport.borrow().state(),
                crate::rtc_transport::TransportState::Closed
                    | crate::rtc_transport::TransportState::Failed
            )
        {
            controls.pause(transport, "waiting for a current Call lease");
            paused = true;
        }
        if let Some(cut) = store.read(|store| call_media_epoch_cut(store, &session)) {
            if let Some(old) = &previous
                && cut.group.current_key_access_revision > old.group.current_key_access_revision
            {
                for actor in old.scope_members.difference(&cut.scope_members) {
                    let target = (actor.clone(), None);
                    if !exclusions.contains(&target) {
                        exclusions.push(target);
                    }
                }
                collect_roster_endpoint_exclusions(&old.roster, &cut.roster, &mut exclusions);
            }
            let resume = prepare_sfu_epoch_change(
                transport,
                controls,
                &mut paused,
                session.epoch_id,
                cut.group.epoch,
                cut.group.current_key_access_revision == cut.group.covered_key_access_revision,
                !exclusions.is_empty(),
            );
            if let Err(err) = rotation
                .drive(
                    base,
                    token,
                    store,
                    join,
                    &cut.roster.last_source.source_commit.commit_id,
                    &cut.group,
                )
                .await
            {
                tracing::debug!(?err, "deferred conference membership repair");
            }
            if resume && still_active() {
                let device = arkret_sdk::DeviceId::new(join.device_id.clone())
                    .map_err(|err| err.to_string())?;
                let (checkpoint, evidence) = store.read(|store| {
                    (
                        crate::media::rtc::call_checkpoint(
                            store,
                            &request.realm_id,
                            &request.call_id,
                        ),
                        crate::media::rtc::current_media_governance_evidence(
                            store,
                            &request.realm_id,
                            &request.call_id,
                            device.as_str(),
                            request
                                .governance_evidence
                                .as_ref()
                                .is_some_and(|e| e.media_plaintext_ui_confirmed),
                        ),
                    )
                });
                let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
                if let (Some(checkpoint), Some(evidence)) = (checkpoint, evidence)
                    && let Ok(exporter) = crate::media::rtc::CallMlsExporter::for_call(
                        Some(checkpoint.clone()),
                        secure_store.as_ref(),
                        &join.account_id,
                        &device,
                    )
                    && exporter
                        .current_governance_binding(&checkpoint, &cut.group)
                        .is_ok()
                    && exporter
                        .excludes_call_endpoints(&exclusions)
                        .unwrap_or(false)
                {
                    request.governance_evidence = Some(evidence);
                    let renewed = join_via_api(
                        base,
                        token,
                        &request,
                        &join.account_id,
                        &device,
                        Some(checkpoint),
                        None,
                    )
                    .await;
                    let (next, keys) = match renewed {
                        Ok(renewed) => renewed,
                        Err(error) => {
                            tracing::debug!(?error, "deferred paused media credential recovery");
                            previous = Some(cut);
                            crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1))
                                .await;
                            continue;
                        }
                    };
                    if next.epoch_id != cut.group.epoch
                        || next.participant_id != session.participant_id
                        || next.connect_url != session.connect_url
                        || next.focus_id != session.focus_id
                    {
                        return Err(
                            "renewed credentials differ from the established participant or focus"
                                .into(),
                        );
                    }
                    if !still_active() {
                        return Ok(());
                    }
                    if store
                        .read(|store| call_media_epoch_cut(store, &session))
                        .is_none_or(|latest| latest.authority() != cut.authority())
                    {
                        previous = Some(cut);
                        continue;
                    }
                    let receipt = submit_call_state_participant(
                        base,
                        token,
                        &request.realm_id,
                        &request.call_id,
                        &request.actor_id,
                        &request.device_id,
                        FocusChange::Join,
                        &next,
                    )
                    .await;
                    let commit = match receipt {
                        Ok(commit) => commit,
                        Err(error) => {
                            tracing::debug!(%error, "deferred paused media roster refresh");
                            previous = Some(cut);
                            crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1))
                                .await;
                            continue;
                        }
                    };
                    if !finish_sfu_refresh(
                        transport,
                        controls,
                        store,
                        leg,
                        &cut,
                        &next,
                        keys,
                        commit,
                        &still_active,
                    )
                    .await?
                    {
                        previous = Some(cut);
                        continue;
                    }
                    renew_at = next_sfu_renewal(&next);
                    session = next;
                    session.frame_key.zeroize();
                    exclusions.clear();
                    paused = false;
                }
            }
            previous = Some(cut);
        } else if !paused {
            controls.pause(transport, "waiting for current call authorization");
            paused = true;
        }
        if paused || arkret_canonical::Timestamp::now() < renew_at {
            continue;
        }
        let Some(expected) = previous.as_ref() else {
            continue;
        };
        let can_renew = || {
            still_active()
                && store.read(|store| {
                    leg.current(store, &join.realm_id, &join.call_id).is_some()
                        && call_media_epoch_cut(store, &session).is_some_and(|latest| {
                            latest.authority() == expected.authority()
                                && leg.commit.borrow().as_ref().is_some_and(|commit| {
                                    latest.accepted_join(&session, commit).is_some()
                                })
                        })
                })
        };
        if !can_renew() {
            controls.pause(transport, "waiting for a current Call lease");
            paused = true;
            continue;
        }
        let api = crate::transport::auth::authed_api_ready(base, token.to_owned())
            .await
            .map_err(|e| e.to_string())?;
        if !can_renew() {
            continue;
        }
        request.verified_media_bindings = crate::media::service_route::evaluate_media_routes(
            base,
            &request.realm_id,
            &request.media_service_ids,
        )
        .await
        .map_err(|e| e.to_string())?;
        if !can_renew() {
            continue;
        }
        let credentials = crate::media::rtc::exchange_focus_credentials(&api, &request)
            .await
            .map_err(media_error_label)?;
        if !can_renew() {
            continue;
        }
        let device =
            arkret_sdk::DeviceId::new(join.device_id.clone()).map_err(|err| err.to_string())?;
        let checkpoint =
            store.read(|s| crate::media::rtc::call_checkpoint(s, &join.realm_id, &join.call_id));
        let (next, keys) = join_via_api(
            base,
            token,
            &request,
            &join.account_id,
            &device,
            checkpoint,
            Some(credentials),
        )
        .await
        .map_err(media_error_label)?;
        if !can_renew() {
            continue;
        }
        if next.epoch_id != session.epoch_id
            || next.participant_id != session.participant_id
            || next.connect_url != session.connect_url
            || next.focus_id != session.focus_id
        {
            return Err(
                "renewed credentials differ from the established participant or focus".into(),
            );
        }
        let commit = submit_call_state_participant(
            base,
            token,
            &request.realm_id,
            &request.call_id,
            &request.actor_id,
            &request.device_id,
            FocusChange::Join,
            &next,
        )
        .await?;
        if !finish_sfu_refresh(
            transport,
            controls,
            store,
            leg,
            expected,
            &next,
            keys,
            commit,
            &still_active,
        )
        .await?
        {
            if !still_active() {
                transport.borrow_mut().close();
                return Ok(());
            }
            controls.pause(transport, "waiting for verified credential refresh");
            paused = true;
            continue;
        }
        session = next;
        session.frame_key.zeroize();
        renew_at = next_sfu_renewal(&session);
    }
}

/// Both periodic renewal and epoch repair have already submitted exactly one
/// join. Keep its credentials until its own synchronized lease can be used.
#[allow(clippy::too_many_arguments)]
async fn finish_sfu_refresh(
    transport: &SharedTransport,
    controls: &SfuMediaControls,
    store: &StateStoreHandle,
    leg: &MediaLeg,
    expected: &CallMediaEpochCut,
    next: &JoinedMediaSession,
    keys: PerSenderFrameKeys,
    commit: arkret_wire::StreamCommitId,
    still_active: impl Fn() -> bool,
) -> Result<bool, String> {
    use garth::call_media_lease::{PendingRefresh, RefreshDecision};
    let pending = PendingRefresh {
        authority: expected.authority(),
        commit: &commit,
        expires_at: next.participant_binding.expires_at,
    };
    let observe = |connected| {
        store.read(|s| {
            let latest = call_media_epoch_cut(s, next);
            let grant = crate::call_media_lease::current_bound(
                s,
                &next.realm_id,
                &next.call_id,
                leg.epoch,
                &commit,
            );
            let decision = pending.decide(
                arkret_canonical::Timestamp::now(),
                latest.as_ref().map(CallMediaEpochCut::authority),
                latest
                    .as_ref()
                    .and_then(|cut| cut.accepted_join(next, &commit)),
                grant.as_ref(),
                connected,
            );
            (decision, latest, grant)
        })
    };
    let refreshed = loop {
        if !still_active() {
            return Ok(false);
        }
        let connected =
            transport.borrow().state() == crate::rtc_transport::TransportState::Connected;
        let (decision, latest, _) = observe(connected);
        match decision {
            RefreshDecision::Wait => {
                crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(100)).await;
            }
            RefreshDecision::Discard => return Ok(false),
            RefreshDecision::UpdateCredentials => {
                leg.adopt_verified(commit.clone());
                let refresh = transport.borrow_mut().update_sfu_credentials(next);
                refresh.await.map_err(media_error_label)?;
                return Ok(still_active() && observe(true).0 == RefreshDecision::UpdateCredentials);
            }
            RefreshDecision::Reconnect => {
                let Some(latest) = latest else {
                    return Ok(false);
                };
                break latest;
            }
        }
    };
    controls.pause(transport, "reconnecting with verified credentials");
    let devices = refreshed
        .roster
        .effective_participants()
        .map_err(|error| error.to_string())?
        .iter()
        .filter_map(|participant| {
            Some((
                participant.participant_id.clone()?,
                match &participant.endpoint {
                    arkret_wire::EndpointId::Device { device_id } => device_id.to_string(),
                    arkret_wire::EndpointId::AgentRuntime {
                        verification_method,
                    } => verification_method.to_string(),
                },
            ))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let replaced = connect_recovered_sfu(
        transport,
        controls,
        next,
        |replacement| {
            replacement.set_expected_participants(&devices.keys().cloned().collect());
            replacement.set_remote_key_source(Rc::new(keys), devices);
        },
        || {
            if !still_active() {
                return false;
            }
            let (decision, latest, grant) = observe(false);
            decision == RefreshDecision::Reconnect
                && grant.is_some_and(|grant| {
                    (!next.desired_media.audio || grant.audio)
                        && (!next.desired_media.video || grant.video)
                        && (!next.desired_media.screen || grant.screen)
                })
                && latest.is_some_and(|latest| {
                    latest.roster.last_source.source_commit.commit_id
                        == refreshed.roster.last_source.source_commit.commit_id
                })
        },
    )
    .await
    .map_err(media_error_label)?;
    if replaced {
        leg.adopt_verified(commit);
    }
    Ok(replaced)
}

fn next_sfu_renewal(session: &JoinedMediaSession) -> arkret_canonical::Timestamp {
    let remaining = (session.participant_binding.expires_at - arkret_canonical::Timestamp::now())
        .as_secs()
        .max(1) as u64;
    let ice = &session.ice_config;
    let delay = ice_delay(ice, ice.refresh_lead_ms.max(ice.ttl_ms / 4))
        .min(remaining * 3 / 4)
        .max(1);
    arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(delay as i64)
}

fn ice_delay(ice: &arkret_signatures::media::IceConfig, lead_ms: u64) -> u64 {
    let offset_ms = i64::try_from(ice.ttl_ms.saturating_sub(lead_ms)).unwrap_or(i64::MAX);
    let refresh_at = ice.issued_at + jiff::SignedDuration::from_millis(offset_ms);
    (refresh_at - arkret_canonical::Timestamp::now())
        .as_secs()
        .max(0) as u64
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn renew_peer_ice(
    transport: &SharedTransport,
    leg: &MediaLeg,
    mut ice: arkret_signatures::media::IceConfig,
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
    seq: glory::prelude::Cage<u64>,
    store: &crate::runtime::input::StateStoreHandle,
) -> Result<(), String> {
    loop {
        let lead = ice.refresh_lead_ms.max(ice.ttl_ms / 4);

        let delay = ice_delay(&ice, lead);
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(delay.max(1))).await;
        if transport.borrow().state() == crate::rtc_transport::TransportState::Closed {
            return Ok(());
        }
        leg.require(store, join)?;
        ice = read_peer_ice(base, token, join).await?;
        leg.require(store, join)?;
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

/// A completed handshake activates the Call. Transport failure is local;
/// only a separate, explicit user action may author a roster leave.
pub(super) async fn finish_peer_answer(
    base: &str,
    token: &str,
    join: &MediaJoinRequest,
) -> Result<(), String> {
    let payload = arkret_sdk::CallStatePayload {
        call_id: arkret_sdk::CallId::new(join.call_id.clone()).map_err(|e| e.to_string())?,
        state_transition: Some(arkret_sdk::CallStateTransition {
            from: arkret_sdk::CallLifecycleState::Connecting,
            to: arkret_sdk::CallLifecycleState::Active,
            failure_reason_code: None,
            timeout_basis: None,
        }),
        roster_delta: None,
        focus: None,
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
    };
    submit_call_payload(base, token, &join.realm_id, &join.actor_id, payload)
        .await
        .map(|_| ())
}

/// Produce an explicit leave only from a complete accepted roster. Freeze
/// its exact revision before any asynchronous work; never rebase a stale leave.
pub(super) fn accepted_leave(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
    account: &arkret_sdk::AccountId,
    device_id: &str,
) -> Option<(arkret_sdk::CallStatePayload, arkret_sdk::StreamCommitId)> {
    let view = store.call_product_view(realm_id)?;
    let call_id = arkret_sdk::CallId::new(call_id.to_owned()).ok()?;
    let actor_id = arkret_sdk::ActorId::account(account.clone());
    let roster = view.call_roster_current(&call_id).ok()??;
    let admitted_leg = roster
        .entries
        .iter()
        .find(|entry| {
            matches!(&entry.value, arkret_sdk::CallRosterDelta::Join { participant }
            if participant.actor_id == actor_id && matches!(&participant.endpoint,arkret_wire::EndpointId::Device{device_id:id} if id.as_str()==device_id))
        })?
        .source_commit
        .commit_id
        .clone();
    Some((
        arkret_sdk::CallStatePayload {
            call_id,
            state_transition: None,
            roster_delta: Some(arkret_sdk::CallRosterDelta::Leave {
                actor_id,
                endpoint: arkret_wire::EndpointId::Device {
                    device_id: arkret_sdk::DeviceId::new(device_id.to_owned()).ok()?,
                },
                expected_commit_id: roster.last_source.source_commit.commit_id,
            }),
            focus: None,
            recording_transition: None,
            transcript_transition: None,
            moderation_delta: None,
        },
        admitted_leg,
    ))
}

pub(super) async fn submit_call_payload(
    base: &str,
    api_token: &str,
    realm_id: &str,
    actor: &str,
    payload: arkret_sdk::CallStatePayload,
) -> Result<arkret_sdk::StreamCommitId, String> {
    let call_id = payload.call_id.clone();
    payload.validate().map_err(str::to_owned)?;
    let scope = crate::transport::media::call_scope::parent_scope(realm_id)
        .map_err(|error| error.to_string())?;
    let principal = crate::mls_api_helpers::principal_core_id(actor).map_err(|e| e.to_string())?;
    with_authed_api(base, api_token.to_owned(), move |api| async move {
        let submitter = api.event_submitter()?;
        let authority = submitter.authority()?;
        anyhow::ensure!(principal == authority.principal_id, "Call author changed");
        let op = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::CallState,
        >(
            scope.clone(),
            arkret_sdk::ActorId::account(authority.clone()),
            payload,
        )
        .target_ref(call_id.as_str())
        .build_sdk_event("inkson")?;
        let own = crate::transport::own_station_results::client_for_http(submitter.http()).await?;
        crate::transport::media::call_scope::require_call_origin(
            &own,
            &scope,
            &call_id,
            submitter.authority()?,
        )
        .await?;
        let accepted = submitter.submit_sdk_event(&op).await?;
        accepted
            .commit
            .filter(|c| {
                c.event_ref.as_str() == accepted.event_id && c.stream_ref.scope_ref() == scope
            })
            .map(|c| c.commit_id)
            .ok_or_else(|| anyhow::anyhow!("Call roster submission has no accepted Commit"))
    })
    .await
    .map_err(|err| err.display())
}

pub(super) fn media_error_label(err: RtcClientError) -> String {
    format!("call failed: {} ({})", err.as_wire(), err.i18n_key())
}

/// A transport and its watchdog follow only explicit, verified refreshes of
/// the join that established this leg. A new dial gets a separate binding.
#[derive(Clone)]
pub(super) struct MediaLeg {
    epoch: u64,
    commit: Rc<RefCell<Option<arkret_wire::StreamCommitId>>>,
}

impl MediaLeg {
    pub(super) fn new(epoch: u64, commit: arkret_wire::StreamCommitId) -> Self {
        Self {
            epoch,
            commit: Rc::new(RefCell::new(Some(commit))),
        }
    }

    fn live(&self) -> bool {
        self.commit.borrow().is_some()
            && self.epoch == crate::identity::device_directory::session_cache_epoch()
    }

    pub(super) fn current(
        &self,
        store: &crate::state::LocalStateStore,
        realm: &str,
        call: &str,
    ) -> Option<arkret_sdk::CallInvitationMedia> {
        crate::call_media_lease::current_bound(
            store,
            realm,
            call,
            self.epoch,
            self.commit.borrow().as_ref()?,
        )
    }

    pub(super) fn require(
        &self,
        store: &StateStoreHandle,
        join: &MediaJoinRequest,
    ) -> Result<(), String> {
        store
            .read(|s| self.current(s, &join.realm_id, &join.call_id))
            .map(|_| ())
            .ok_or_else(|| "Call leg is no longer authorized".to_owned())
    }

    fn adopt_verified(&self, commit: arkret_wire::StreamCommitId) {
        if let Some(current) = self.commit.borrow_mut().as_mut() {
            *current = commit;
        }
    }

    pub(super) fn replace(slot: &mut Option<Self>, next: Option<Self>) {
        if let Some(previous) = slot.take() {
            previous.commit.borrow_mut().take();
        }
        *slot = next;
    }
}

/// Require an unexpired leg lease before capture or connection. Weak ownership
/// prevents the watchdog from keeping an abandoned transport alive.
pub(super) async fn bind_media_lease(
    transport: &SharedTransport,
    store: &crate::runtime::input::StateStoreHandle,
    join: &MediaJoinRequest,
    conference: bool,
    leg: &MediaLeg,
) -> Result<(), String> {
    let realm = join.realm_id.clone();
    let call = join.call_id.clone();
    let requested = join.desired_media;
    let store = store.clone();
    let initial = |grant: &arkret_sdk::CallInvitationMedia| {
        (!requested.audio || grant.audio)
            && (!requested.video || grant.video)
            && (!requested.screen || grant.screen)
    };
    for _ in 0..120 {
        if !leg.live() {
            return Err("Session changed before media admission".into());
        }
        if let Some(grant) = store.read(|s| leg.current(s, &realm, &call)) {
            if !initial(&grant) {
                return Err("Media lease does not cover the requested capture".into());
            }
            let weak = Rc::downgrade(transport);
            let leg = leg.clone();
            let context =
                crate::presentation::require_current_context().map_err(|e| e.to_string())?;
            context
                .spawn(async move {
                    let mut prior = grant;
                    loop {
                        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(100))
                            .await;
                        let Some(transport) = weak.upgrade() else {
                            return;
                        };
                        let mut media = transport.borrow_mut();
                        let Some(grant) = store.read(|s| leg.current(s, &realm, &call)) else {
                            media.close();
                            if conference && leg.live() {
                                continue;
                            }
                            return;
                        };
                        if (prior.audio && !grant.audio && media.set_audio_muted(true).is_err())
                            || (prior.video && !grant.video && media.set_video_muted(true).is_err())
                            || (prior.screen
                                && !grant.screen
                                && media.set_screen_share(false).is_err())
                        {
                            media.close();
                            if conference && leg.live() {
                                continue;
                            }
                            return;
                        }
                        prior = grant;
                    }
                })
                .map_err(|_| "Media lease watchdog unavailable".to_owned())?;
            return Ok(());
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(100)).await;
    }
    Err("No current media lease for this call leg".into())
}

/// Record exact departed device endpoints so single-device revocation in a
/// multi-device account still enforces leaf exclusion before resuming media.
fn collect_roster_endpoint_exclusions(
    old_roster: &arkret_sdk::CallRosterCurrentValue,
    next_roster: &arkret_sdk::CallRosterCurrentValue,
    exclusions: &mut Vec<ExcludedEndpoint>,
) {
    let active_endpoints = |roster: &arkret_sdk::CallRosterCurrentValue| {
        let mut set = std::collections::BTreeSet::<(String, String)>::new();
        for entry in &roster.entries {
            if let arkret_sdk::CallRosterDelta::Join { participant } = &entry.value
                && let arkret_sdk::EndpointId::Device { device_id } = &participant.endpoint
            {
                set.insert((participant.actor_id.to_string(), device_id.to_string()));
            }
        }
        set
    };
    let next_set = active_endpoints(next_roster);
    for entry in &old_roster.entries {
        if let arkret_sdk::CallRosterDelta::Join { participant } = &entry.value
            && let arkret_sdk::EndpointId::Device { device_id } = &participant.endpoint
        {
            let key = (participant.actor_id.to_string(), device_id.to_string());
            if !next_set.contains(&key) {
                let target = (participant.actor_id.clone(), Some(device_id.to_string()));
                if !exclusions.contains(&target) {
                    exclusions.push(target);
                }
            }
        }
    }
}

#[cfg(test)]
mod rekey_and_capture_ui_tests {
    use crate::views::call::types::{RecordingState, TranscriptionState};

    #[test]
    fn verified_refresh_only_updates_watchers_of_its_own_leg() {
        let first = arkret_wire::StreamCommitId::from_digest([1; 32]);
        let second = arkret_wire::StreamCommitId::from_digest([2; 32]);
        let leg = super::MediaLeg::new(7, first.clone());
        let watcher = leg.clone();
        let redial = super::MediaLeg::new(7, first.clone());
        leg.adopt_verified(second.clone());
        assert_eq!(*watcher.commit.borrow(), Some(second.clone()));
        let mut slot = Some(leg.clone());
        super::MediaLeg::replace(&mut slot, Some(redial.clone()));
        leg.adopt_verified(second);
        assert!(watcher.commit.borrow().is_none());
        assert_eq!(*redial.commit.borrow(), Some(first));
    }

    #[test]
    fn recording_and_transcription_states_cover_full_g03_2032_lifecycle() {
        assert_eq!(RecordingState::Off.as_data_state(), "off");
        assert_eq!(RecordingState::Pending.as_data_state(), "pending");
        assert_eq!(RecordingState::Recording.as_data_state(), "recording");
        assert_eq!(RecordingState::Stopped.as_data_state(), "stopped");
        assert_eq!(RecordingState::Ready.as_data_state(), "ready");
        assert_eq!(RecordingState::Failed.as_data_state(), "failed");
        assert!(RecordingState::Recording.is_active_capture());
        assert!(!RecordingState::Stopped.is_active_capture());
        assert!(!RecordingState::Ready.is_active_capture());
        assert!(!RecordingState::Failed.is_active_capture());

        assert_eq!(TranscriptionState::Off.as_data_state(), "off");
        assert_eq!(TranscriptionState::Pending.as_data_state(), "pending");
        assert_eq!(
            TranscriptionState::Transcribing.as_data_state(),
            "transcribing"
        );
        assert_eq!(TranscriptionState::Stopped.as_data_state(), "stopped");
        assert_eq!(TranscriptionState::Ready.as_data_state(), "ready");
        assert_eq!(TranscriptionState::Failed.as_data_state(), "failed");
        assert!(TranscriptionState::Transcribing.is_active_capture());
        assert!(!TranscriptionState::Ready.is_active_capture());
    }
}
