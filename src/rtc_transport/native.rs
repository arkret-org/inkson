//! Desktop SFU media runs the genuine bundled LiveKit SDK in a dedicated Wry process.
//! The Glory window owns its private pipe, task, and bounded shutdown. Verified roster
//! identities and sender-bound MLS exporter keys remain enforced in this transport.
//! Desktop P2P remains unavailable because no native RtcPeerConnection is linked.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use zeroize::Zeroize;

use super::native_host::{DriverCommand, DriverConfig, DriverEvent, MediaHost, MediaKind};
use super::{
    LocalMediaState, LocalSignal, MediaTransport, RemoteParticipant, TransportState,
    ensure_valid_frame_key,
};
use crate::media::rtc::{
    JoinedMediaSession, PerSenderFrameKeys, RtcClientError, cross_check_participant_id,
};

/// One call owns one isolated media process.
pub struct NativeRtcTransport {
    desired_audio: bool,
    desired_video: bool,
    desired_screen: bool,
    connect_url: String,
    backend_token: String,
    frame_key: Vec<u8>,
    frame_key_installed: bool,
    /// Local sender's SFU participant identity, bound into the local frame-key
    /// install (`media-service-binding.md` §8.1: keys are sender-bound).
    local_identity: String,
    /// Per-sender remote frame-key deriver (retains the live MLS exporter) plus
    /// the `participant_id → device_id` map from the verified
    /// `ak.component.call.roster.v1` effective OR-Set. Moved into the driver event loop
    /// so each remote sender's recomputed key is injected into the webview
    /// LiveKit provider under the remote identity.
    remote_keys: Rc<RefCell<Option<Rc<PerSenderFrameKeys>>>>,
    identity_to_device: Rc<RefCell<BTreeMap<String, String>>>,
    last_epoch_id: Option<u64>,
    key_index: Rc<RefCell<u32>>,
    local: LocalMediaState,
    state: Rc<RefCell<TransportState>>,
    remotes: Rc<RefCell<Vec<RemoteParticipant>>>,
    /// Expected effective call-roster SFU-local identities, seeded by
    /// the controller before `connect_sfu` and read inside the event loop for
    /// the MEDIA-2 cross-check.
    expected_participants: Rc<RefCell<BTreeSet<String>>>,
    bridge: Option<Rc<MediaHost>>,
}

impl NativeRtcTransport {
    pub fn new(session: &JoinedMediaSession) -> Self {
        Self {
            desired_audio: session.desired_media.audio,
            desired_video: session.desired_media.video,
            desired_screen: session.desired_media.screen,
            connect_url: session.connect_url.clone(),
            backend_token: session.backend_token.clone(),
            frame_key: Vec::new(),
            frame_key_installed: false,
            local_identity: session.participant_id.clone(),
            remote_keys: Rc::new(RefCell::new(None)),
            identity_to_device: Rc::new(RefCell::new(BTreeMap::new())),
            last_epoch_id: None,
            key_index: Rc::new(RefCell::new(0)),
            local: LocalMediaState::default(),
            state: Rc::new(RefCell::new(TransportState::Idle)),
            remotes: Rc::new(RefCell::new(Vec::new())),
            expected_participants: Rc::new(RefCell::new(BTreeSet::new())),
            bridge: None,
        }
    }

    fn reconcile(&mut self, expected: BTreeSet<String>, refresh: Vec<String>) {
        self.remotes.borrow_mut().retain(|remote| {
            expected.contains(&remote.identity) && refresh.binary_search(&remote.identity).is_err()
        });
        if let Some(bridge) = self.bridge.as_ref()
            && bridge
                .send(DriverCommand::ReconcileRoster {
                    expected: expected.into_iter().collect(),
                    refresh,
                })
                .is_err()
        {
            self.close();
        }
    }

    fn ensure_frame_key(&self) -> Result<(), RtcClientError> {
        if self.frame_key_installed {
            Ok(())
        } else {
            Err(RtcClientError::E2eeKeySourceUnauthorised)
        }
    }

    fn drive_sfu_mute(&self, kind: MediaKind, muted: bool) -> Result<bool, RtcClientError> {
        let Some(bridge) = self.bridge.as_ref() else {
            return Ok(false);
        };
        bridge
            .send(DriverCommand::SetMuted { kind, muted })
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        Ok(true)
    }
}

impl MediaTransport for NativeRtcTransport {
    fn start_local_capture(&mut self) -> Result<LocalMediaState, RtcClientError> {
        // On desktop the actual mic/cam capture is performed by the
        // livekit-client SDK inside the webview when `connect_sfu` publishes;
        // there is no separate native capture step. Record the desired capture
        // intent so the FSM/UI reflects it, mirroring the web backend.
        self.local.audio_captured = self.desired_audio;
        self.local.video_captured = self.desired_video;
        Ok(self.local)
    }

    fn set_audio_muted(&mut self, muted: bool) -> Result<bool, RtcClientError> {
        if self.drive_sfu_mute(MediaKind::Audio, muted)? {
            self.local.audio_muted = muted;
            return Ok(muted);
        }
        // No SFU bridge: the 1:1 P2P path is not driven on desktop.
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn set_video_muted(&mut self, muted: bool) -> Result<bool, RtcClientError> {
        if self.drive_sfu_mute(MediaKind::Video, muted)? {
            self.local.video_muted = muted;
            return Ok(muted);
        }
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn set_screen_share(&mut self, enabled: bool) -> Result<bool, RtcClientError> {
        let Some(bridge) = self.bridge.as_ref() else {
            return Err(RtcClientError::DesktopMediaUnavailable);
        };
        bridge
            .send(DriverCommand::SetScreen { enabled })
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        self.desired_screen = enabled;
        self.local.screen_captured = enabled;
        Ok(enabled)
    }

    fn install_frame_key(
        &mut self,
        participant_id: &str,
        epoch_id: u64,
        key: &[u8],
    ) -> Result<(), RtcClientError> {
        ensure_valid_frame_key(key)?;
        if let Some(last_epoch_id) = self.last_epoch_id
            && epoch_id <= last_epoch_id
        {
            return Err(RtcClientError::E2eeKeySourceUnauthorised);
        }
        let key_index = (epoch_id & u64::from(u32::MAX)) as u32;
        if let Some(bridge) = &self.bridge {
            bridge
                .send(DriverCommand::SetE2eeKey {
                    identity: participant_id.to_owned(),
                    key: key.to_vec(),
                    key_index,
                })
                .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        }
        // Retain the verified 32-byte MLS-exporter key and the local sender
        // identity it is bound to so `connect_sfu` can inject it into the
        // LiveKit SenderKeyProvider under that identity in the webview.
        self.frame_key.zeroize();
        self.frame_key.extend_from_slice(key);
        if !participant_id.trim().is_empty() {
            self.local_identity = participant_id.to_owned();
        }
        self.last_epoch_id = Some(epoch_id);
        *self.key_index.borrow_mut() = key_index;
        self.frame_key_installed = true;
        Ok(())
    }

    fn set_remote_key_source(
        &mut self,
        keys: Rc<PerSenderFrameKeys>,
        identity_to_device: BTreeMap<String, String>,
    ) {
        *self.remote_keys.borrow_mut() = Some(keys);
        *self.identity_to_device.borrow_mut() = identity_to_device;
        if self.bridge.is_some() {
            let expected = self.expected_participants.borrow().clone();
            let refresh = expected.iter().cloned().collect();
            self.reconcile(expected, refresh);
        }
    }

    fn clear_frame_keys(&mut self) {
        self.frame_key.zeroize();
        self.frame_key_installed = false;
        *self.remote_keys.borrow_mut() = None;
        self.identity_to_device.borrow_mut().clear();
    }

    fn set_expected_participants(&mut self, expected: &BTreeSet<String>) {
        *self.expected_participants.borrow_mut() = expected.clone();
    }

    fn update_roster(&mut self, devices: BTreeMap<String, String>) {
        let expected: BTreeSet<_> = devices.keys().cloned().collect();
        if *self.identity_to_device.borrow() == devices
            && *self.expected_participants.borrow() == expected
        {
            return;
        }
        let previous = self.identity_to_device.replace(devices);
        let refresh = previous
            .into_iter()
            .filter_map(|(identity, device)| {
                (expected.contains(&identity)
                    && self.identity_to_device.borrow().get(&identity) != Some(&device))
                .then_some(identity)
            })
            .collect();
        self.set_expected_participants(&expected);
        self.reconcile(expected, refresh);
    }

    fn connect_sfu(&mut self, session: &JoinedMediaSession) -> Result<(), RtcClientError> {
        self.ensure_frame_key()?;
        if session.connect_url.trim().is_empty() || session.backend_token.trim().is_empty() {
            return Err(RtcClientError::FocusUnavailableForClient);
        }
        self.connect_url = session.connect_url.clone();
        self.backend_token = session.backend_token.clone();

        let owner = crate::presentation::current_context()
            .and_then(|context| context.state_scope())
            .ok_or(RtcClientError::FocusUnavailableForClient)?;
        let (bridge, mut receiver) = MediaHost::launch(DriverConfig {
            connect_url: session.connect_url.clone(),
            backend_token: session.backend_token.clone(),
            audio: self.desired_audio,
            video: self.desired_video,
            frame_key: self.frame_key.clone(),
            local_identity: self.local_identity.clone(),
            key_index: *self.key_index.borrow(),
        })
        .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        let bridge = Rc::new(bridge);
        self.bridge = Some(bridge.clone());
        *self.state.borrow_mut() = TransportState::Connecting;
        let state = self.state.clone();
        let remotes = self.remotes.clone();
        let expected = self.expected_participants.clone();
        let remote_keys = self.remote_keys.clone();
        let identity_to_device = self.identity_to_device.clone();
        let key_index = self.key_index.clone();
        owner
            .spawn(async move {
                while let Some(event) = receiver.recv().await {
                    if *state.borrow() == TransportState::Closed {
                        let _ = bridge.send(DriverCommand::Leave);
                        return;
                    }
                    match event {
                        DriverEvent::Ready => {}
                        DriverEvent::Connected => *state.borrow_mut() = TransportState::Connected,
                        DriverEvent::Participant { identity } => {
                            if !handle_driver_participant(
                                &bridge,
                                identity,
                                &expected,
                                &remote_keys,
                                &identity_to_device,
                                *key_index.borrow(),
                                &remotes,
                            ) {
                                *state.borrow_mut() = TransportState::Failed;
                                break;
                            }
                        }
                        DriverEvent::Failed { .. } => {
                            let mut current = state.borrow_mut();
                            if *current != TransportState::Connected {
                                *current = TransportState::Failed;
                            }
                        }
                        DriverEvent::Left => {
                            *state.borrow_mut() = TransportState::Closed;
                            return;
                        }
                    }
                }
                if *state.borrow() != TransportState::Closed {
                    *state.borrow_mut() = TransportState::Failed;
                }
            })
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;

        Ok(())
    }

    fn on_participant_connected(
        &mut self,
        identity: &str,
        expected: &BTreeSet<String>,
    ) -> Result<(), RtcClientError> {
        cross_check_participant_id(identity, expected)?;
        let mut roster = self.remotes.borrow_mut();
        if !roster.iter().any(|r| r.identity == identity) {
            roster.push(RemoteParticipant {
                identity: identity.to_owned(),
                audio_active: true,
                video_active: false,
                screen_active: false,
            });
        }
        drop(roster);
        Ok(())
    }

    fn state(&self) -> TransportState {
        *self.state.borrow()
    }

    fn remotes(&self) -> Vec<RemoteParticipant> {
        self.remotes.borrow().clone()
    }

    fn close(&mut self) {
        // Ask the webview driver to disconnect the real room, then drop the
        // bridge so its event loop ends.
        if let Some(bridge) = self.bridge.take() {
            bridge.shutdown();
        }
        self.remotes.borrow_mut().clear();
        self.local = LocalMediaState::default();
        self.clear_frame_keys();
        self.backend_token.zeroize();
        *self.state.borrow_mut() = TransportState::Closed;
    }

    fn begin_offer(&mut self) -> Result<(), RtcClientError> {
        // 1:1 P2P uses a raw RtcPeerConnection (web-sys), not linked on native.
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn accept_offer(&mut self, _sdp: &str) -> Result<(), RtcClientError> {
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn accept_answer(&mut self, _sdp: &str) -> Result<(), RtcClientError> {
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn add_remote_candidate(
        &mut self,
        _candidate: &str,
        _sdp_mid: Option<&str>,
        _sdp_m_line_index: Option<u32>,
    ) -> Result<(), RtcClientError> {
        Err(RtcClientError::DesktopMediaUnavailable)
    }

    fn drain_local_signals(
        &mut self,
    ) -> futures_util::future::LocalBoxFuture<'static, Result<Vec<LocalSignal>, RtcClientError>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }
}

impl Drop for NativeRtcTransport {
    fn drop(&mut self) {
        self.close();
    }
}

/// Process a remote participant announcement fail-closed: return `false` only
/// when the bridge IPC channel itself failed (`TransportState::Failed`). When
/// roster validation, device mapping, or frame-key derivation fails, return
/// `true` without admitting the participant to `remotes`.
fn handle_driver_participant(
    bridge: &MediaHost,
    identity: String,
    expected: &Rc<RefCell<BTreeSet<String>>>,
    remote_keys: &Rc<RefCell<Option<Rc<PerSenderFrameKeys>>>>,
    identity_to_device: &Rc<RefCell<BTreeMap<String, String>>>,
    key_index: u32,
    remotes: &Rc<RefCell<Vec<RemoteParticipant>>>,
) -> bool {
    if cross_check_participant_id(&identity, &expected.borrow()).is_err() {
        return true;
    }
    let Some(keys) = remote_keys.borrow().clone() else {
        return true;
    };
    let Some(device) = identity_to_device.borrow().get(&identity).cloned() else {
        return true;
    };
    let Ok(key) = keys.derive_remote_key(&identity, &device) else {
        return true;
    };
    if bridge
        .send(DriverCommand::SetE2eeKey {
            identity: identity.clone(),
            key: key.to_vec(),
            key_index,
        })
        .is_err()
    {
        return false;
    }
    let mut roster = remotes.borrow_mut();
    if !roster.iter().any(|remote| remote.identity == identity) {
        roster.push(RemoteParticipant {
            identity,
            audio_active: true,
            video_active: false,
            screen_active: false,
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::rtc::DesiredMedia;

    fn session() -> JoinedMediaSession {
        let participant_binding = arkret_sdk::CallMediaParticipantBinding {
            signature: "signature".to_owned(),
            issuer_kid: arkret_sdk::DidUrl::new("did:web:media.example#key-1").unwrap(),
            expires_at: chrono::DateTime::parse_from_rfc3339("2026-04-26T00:05:00.000Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        };
        JoinedMediaSession {
            backend_kind: "livekit".to_owned(),
            focus_id: "fra-1".to_owned(),
            connect_url: "wss://livekit.example".to_owned(),
            backend_token: "jwt".to_owned(),
            participant_id: "ak:rtc_participant:self".to_owned(),
            participant_binding,
            device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
            actor_id: ice_config().actor_id,
            ice_config: ice_config(),
            frame_key: zeroize::Zeroizing::new(vec![7u8; 32]),
            desired_media: DesiredMedia::audio_video(),
            realm_id: "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned(),
            call_id: "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned(),
            epoch_id: 0,
        }
    }

    fn ice_config() -> arkret_sdk::IceConfig {
        arkret_sdk::IceConfig {
            endpoint: arkret_wire::EndpointId::Device {
                device_id: arkret_sdk::DeviceId::new(
                    "ak:device:01904100-0000-7000-8000-000000000001",
                )
                .unwrap(),
            },
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs",
                )
                .unwrap(),
            },
            call_id: arkret_sdk::CallId::new(
                "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz",
            )
            .unwrap(),
            actor_id: crate::mls_api_helpers::local_account_actor_id("did:web:alice.example")
                .unwrap(),
            ice_servers: Vec::new(),
            issued_at: chrono::Utc::now(),
            ttl_ms: 300_000,
            refresh_lead_ms: 60_000,
            turn_required: false,
            issuer_did: arkret_sdk::Did::new("did:web:media.example").unwrap(),
        }
    }

    #[test]
    fn call_close_evicts_frame_key_and_device_mapping() {
        let mut transport = NativeRtcTransport::new(&session());
        transport.install_frame_key("local", 0, &[7; 32]).unwrap();
        transport
            .identity_to_device
            .borrow_mut()
            .insert("remote".into(), "device".into());
        transport.close();
        assert!(transport.frame_key.is_empty());
        assert!(transport.ensure_frame_key().is_err());
        assert!(transport.identity_to_device.borrow().is_empty());
    }

    #[test]
    fn starts_idle_before_connect() {
        let session = session();
        let t = NativeRtcTransport::new(&session);
        // The transport does not fabricate a session before connect_sfu runs.
        assert_eq!(t.state(), TransportState::Idle);
        assert!(t.remotes().is_empty());
    }

    #[test]
    fn frame_key_guard_rejects_short_key() {
        let session = session();
        let mut t = NativeRtcTransport::new(&session);
        assert_eq!(
            t.install_frame_key("ak:rtc_participant:self", 0, &[0u8; 16])
                .unwrap_err(),
            RtcClientError::E2eeKeySourceUnauthorised
        );
        assert!(
            t.install_frame_key("ak:rtc_participant:self", 0, &[0u8; 32])
                .is_ok()
        );
    }

    #[test]
    fn install_frame_key_enforces_monotonic_epoch_id_and_advances_key_index() {
        let (host, receiver) = MediaHost::test_channel();
        let mut t = NativeRtcTransport::new(&session());
        t.bridge = Some(Rc::new(host));
        t.install_frame_key("ak:rtc_participant:self", 3, &[1u8; 32])
            .unwrap();
        assert_eq!(*t.key_index.borrow(), 3);
        assert_eq!(
            t.install_frame_key("ak:rtc_participant:self", 3, &[2u8; 32])
                .unwrap_err(),
            RtcClientError::E2eeKeySourceUnauthorised
        );
        assert_eq!(
            t.install_frame_key("ak:rtc_participant:self", 2, &[2u8; 32])
                .unwrap_err(),
            RtcClientError::E2eeKeySourceUnauthorised
        );
        t.install_frame_key("ak:rtc_participant:self", 4, &[3u8; 32])
            .unwrap();
        assert_eq!(*t.key_index.borrow(), 4);

        let mut observed_indices = Vec::new();
        while let Ok(frame) = receiver.try_recv() {
            let body = &frame[..frame.len() - 1];
            let cmd: DriverCommand = serde_json::from_slice(body).unwrap();
            if let DriverCommand::SetE2eeKey { key_index, .. } = cmd {
                observed_indices.push(key_index);
            }
        }
        assert_eq!(observed_indices, vec![3, 4]);
    }

    #[test]
    fn update_roster_updates_shared_maps_and_emits_reconcile_eviction() {
        let (host, receiver) = MediaHost::test_channel();
        let mut t = NativeRtcTransport::new(&session());
        t.bridge = Some(Rc::new(host));
        let shared_devices = t.identity_to_device.clone();
        let shared_expected = t.expected_participants.clone();

        t.remotes.borrow_mut().push(RemoteParticipant {
            identity: "ak:rtc_participant:bob".to_owned(),
            audio_active: true,
            video_active: false,
            screen_active: false,
        });
        t.remotes.borrow_mut().push(RemoteParticipant {
            identity: "ak:rtc_participant:removed".to_owned(),
            audio_active: true,
            video_active: false,
            screen_active: false,
        });

        let mut next_devices = BTreeMap::new();
        next_devices.insert(
            "ak:rtc_participant:bob".to_owned(),
            "ak:device:01904100-0000-7000-8000-000000000009".to_owned(),
        );
        t.update_roster(next_devices.clone());

        assert_eq!(*shared_devices.borrow(), next_devices);
        assert!(shared_expected.borrow().contains("ak:rtc_participant:bob"));
        assert!(
            !shared_expected
                .borrow()
                .contains("ak:rtc_participant:removed")
        );
        assert_eq!(t.remotes().len(), 1);
        assert_eq!(t.remotes()[0].identity, "ak:rtc_participant:bob");

        let frame = receiver.try_recv().unwrap();
        let cmd: DriverCommand = serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
        assert!(matches!(
            cmd,
            DriverCommand::ReconcileRoster { ref expected, ref refresh } if refresh.is_empty() && *expected == vec!["ak:rtc_participant:bob".to_owned()]
        ));
        next_devices.insert(
            "ak:rtc_participant:bob".to_owned(),
            "replacement".to_owned(),
        );
        t.update_roster(next_devices);
        assert!(t.remotes().is_empty());
        let frame = receiver.try_recv().unwrap();
        let cmd: DriverCommand = serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
        assert!(
            matches!(&cmd, DriverCommand::ReconcileRoster { expected, refresh }
            if refresh == expected && refresh.as_slice() == ["ak:rtc_participant:bob"])
        );
    }

    #[test]
    fn driver_participant_fails_closed_when_key_source_or_device_missing() {
        let (host, receiver) = MediaHost::test_channel();
        let expected = Rc::new(RefCell::new(BTreeSet::from([
            ("ak:rtc_participant:bob".to_owned())
        ])));
        let remote_keys = Rc::new(RefCell::new(None));
        let identity_to_device = Rc::new(RefCell::new(BTreeMap::from([(
            "ak:rtc_participant:bob".to_owned(),
            "ak:device:01904100-0000-7000-8000-000000000009".to_owned(),
        )])));
        let remotes = Rc::new(RefCell::new(Vec::new()));

        assert!(handle_driver_participant(
            &host,
            "ak:rtc_participant:bob".to_owned(),
            &expected,
            &remote_keys,
            &identity_to_device,
            0,
            &remotes,
        ));
        assert!(remotes.borrow().is_empty());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn connect_sfu_requires_installed_frame_key() {
        let session = session();
        let mut t = NativeRtcTransport::new(&session);
        // Without install_frame_key the E2EE provenance gate fails closed.
        assert_eq!(
            t.connect_sfu(&session).unwrap_err(),
            RtcClientError::E2eeKeySourceUnauthorised
        );
    }

    #[test]
    fn p2p_methods_fail_closed_on_desktop() {
        let session = session();
        let mut t = NativeRtcTransport::new(&session);
        assert_eq!(
            t.begin_offer().unwrap_err(),
            RtcClientError::DesktopMediaUnavailable
        );
        assert_eq!(
            t.accept_offer("v=0").unwrap_err(),
            RtcClientError::DesktopMediaUnavailable
        );
        assert_eq!(
            t.accept_answer("v=0").unwrap_err(),
            RtcClientError::DesktopMediaUnavailable
        );
        // No synthetic signaling is ever emitted.
        assert!(
            futures_util::FutureExt::now_or_never(t.drain_local_signals())
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn on_participant_connected_cross_checks_roster() {
        let session = session();
        let mut t = NativeRtcTransport::new(&session);
        let mut expected = BTreeSet::new();
        expected.insert("ak:rtc_participant:bob".to_owned());
        // Unknown identity is rejected (MEDIA-2).
        assert!(
            t.on_participant_connected("ak:rtc_participant:mallory", &expected)
                .is_err()
        );
        assert!(t.remotes().is_empty());
        // Known identity is surfaced.
        assert!(
            t.on_participant_connected("ak:rtc_participant:bob", &expected)
                .is_ok()
        );
        assert_eq!(t.remotes().len(), 1);
    }
}
