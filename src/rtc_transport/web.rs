//! Browser (wasm) WebRTC transport built on `web-sys`.
//!
//! This is the live web media path: it owns a real
//! [`web_sys::RtcPeerConnection`] configured with the verified ICE servers,
//! captures local microphone / camera via `navigator.mediaDevices`, and
//! performs SDP offer/answer over promises. Because the browser RTC API is
//! promise-based and the [`MediaTransport`] trait is synchronous, SDP and
//! ICE results are produced asynchronously into a shared queue drained by
//! [`MediaTransport::drain_local_signals`].
//!
//! ## Two media paths
//!
//! - **1:1 P2P** stays on the native browser [`web_sys::RtcPeerConnection`]: the SDP offer/answer
//!   is relayed over `ak.call.signal`, so no SFU-specific signaling protocol is involved and a raw
//!   peer connection is correct.
//! - **SFU group calls** go through the real **livekit-client** JS SDK via the thin shim in
//!   [`assets/livekit_shim.js`] (bound by [`crate::rtc_transport::livekit_shim`]). LiveKit speaks a
//!   proprietary signaling protocol that cannot be reimplemented over bare `web-sys`, so
//!   [`MediaTransport::connect_sfu`] drives `room.connect`, local publish, and the
//!   `SenderKeyProvider` instead of an `RtcPeerConnection`.
//!
//! The SFrame frame key (MLS-exporter-derived) is held until the SFU room
//! exists, then injected into LiveKit's E2EE key provider; on the P2P path it
//! gates offer/answer. [`MediaTransport::install_frame_key`] refuses any
//! non-32-byte key (MEDIA-1).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    MediaStream, MediaStreamConstraints, RtcConfiguration, RtcIceCandidate, RtcIceCandidateInit,
    RtcPeerConnection, RtcPeerConnectionIceEvent,
};
use zeroize::Zeroize;

use super::{
    LocalMediaState, LocalSignal, MediaTransport, RemoteParticipant, TransportState,
    ensure_valid_frame_key, livekit_shim,
};
use crate::media::rtc::{
    JoinedMediaSession, PerSenderFrameKeys, RtcClientError, cross_check_participant_id,
};

type CandidateReceiver = tokio::sync::mpsc::UnboundedReceiver<LocalSignal>;

type ParticipantCallback = Rc<RefCell<Option<Closure<dyn FnMut(JsValue)>>>>;

/// Shared opaque LiveKit room handle string set once `room.connect` resolves.
type RoomHandle = Rc<RefCell<Option<String>>>;

pub struct WebRtcTransport {
    pc: Option<RtcPeerConnection>,
    desired_audio: bool,
    desired_video: bool,
    desired_screen: bool,
    connect_url: String,
    backend_token: String,
    ice_servers_json: String,
    relay_only: bool,
    direct: bool,
    state: Rc<RefCell<TransportState>>,
    local: LocalMediaState,
    frame_key_installed: bool,
    last_epoch_id: Option<u64>,
    key_index: Rc<RefCell<u32>>,
    /// 32-byte MLS-exporter-derived SFrame key, retained so it can be injected
    /// into the LiveKit `SenderKeyProvider` once the SFU room exists.
    frame_key: Vec<u8>,
    /// Shared remote roster (cross-checked SFU participants on the LiveKit
    /// path; populated synchronously on the P2P path).
    remotes: Rc<RefCell<Vec<RemoteParticipant>>>,
    /// Expected effective call-roster SFU-local identities, seeded by
    /// the controller before `connect_sfu` and read inside the LiveKit
    /// `ParticipantConnected` callback for the MEDIA-2 cross-check.
    expected_participants: Rc<RefCell<BTreeSet<String>>>,
    /// Local sender's SFU participant identity, bound into the local frame-key
    /// install (`media-service-binding.md` §8.1: keys are sender-bound).
    local_identity: String,
    /// Per-sender remote frame-key deriver (retains the live MLS exporter) plus
    /// the `participant_id → device_id` map from the verified
    /// `ak.component.call.roster.v1` OR-Set. Shared into the LiveKit
    /// `ParticipantConnected` callback so each remote sender's key is derived
    /// (same group exporter + epoch, the remote's own context) and installed.
    remote_keys: Rc<RefCell<Option<Rc<PerSenderFrameKeys>>>>,
    identity_to_device: Rc<RefCell<BTreeMap<String, String>>>,
    /// Live LiveKit room handle (SFU path) once `room.connect` resolves.
    room: RoomHandle,
    candidates: Option<CandidateReceiver>,
    capture_ready: Option<js_sys::Promise>,
    local_description: Option<
        futures_util::future::LocalBoxFuture<'static, Result<Option<LocalSignal>, RtcClientError>>,
    >,
    local_stream: Rc<RefCell<Option<MediaStream>>>,
    // Retained so the JS callbacks are not dropped while the connection
    // is alive.
    _ice_cb: Option<Closure<dyn FnMut(RtcPeerConnectionIceEvent)>>,
    /// Retained LiveKit `ParticipantConnected` callback closure; dropping it
    /// would detach the SDK event listener. Shared so the async connect task
    /// can install it while the transport keeps it alive.
    participant_cb: ParticipantCallback,
}

impl WebRtcTransport {
    pub fn new(session: &JoinedMediaSession) -> Self {
        let mut transport = Self::peer(&session.ice_config, session.desired_media);
        transport.direct = false;
        transport.connect_url = session.connect_url.clone();
        transport.backend_token = session.backend_token.clone();
        transport.local_identity = session.participant_id.clone();
        transport
    }

    pub fn peer(
        ice: &arkret_signatures::media::IceConfig,
        desired: crate::media::rtc::DesiredMedia,
    ) -> Self {
        Self {
            pc: None,
            desired_audio: desired.audio,
            desired_video: desired.video,
            desired_screen: desired.screen,
            connect_url: String::new(),
            backend_token: String::new(),
            local_identity: String::new(),
            ice_servers_json: ice_servers_to_json(ice),
            relay_only: ice.turn_required,
            direct: true,
            state: Rc::new(RefCell::new(TransportState::Idle)),
            local: LocalMediaState::default(),
            frame_key_installed: false,
            last_epoch_id: None,
            key_index: Rc::new(RefCell::new(0)),
            frame_key: Vec::new(),
            remotes: Rc::new(RefCell::new(Vec::new())),
            expected_participants: Rc::new(RefCell::new(BTreeSet::new())),
            remote_keys: Rc::new(RefCell::new(None)),
            identity_to_device: Rc::new(RefCell::new(BTreeMap::new())),
            room: Rc::new(RefCell::new(None)),
            local_description: None,
            capture_ready: None,
            candidates: None,
            local_stream: Rc::new(RefCell::new(None)),
            _ice_cb: None,
            participant_cb: Rc::new(RefCell::new(None)),
        }
    }

    /// Lazily build the `RtcPeerConnection` with the verified ICE servers
    /// and wire the `onicecandidate` relay into the outbound queue.
    fn ensure_pc(&mut self) -> Result<RtcPeerConnection, RtcClientError> {
        if let Some(pc) = &self.pc {
            return Ok(pc.clone());
        }
        let config = RtcConfiguration::new();
        let servers = js_sys::JSON::parse(&self.ice_servers_json)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        config.set_ice_servers(&servers);
        if self.relay_only {
            js_sys::Reflect::set(&config, &"iceTransportPolicy".into(), &"relay".into())
                .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        }
        let pc = RtcPeerConnection::new_with_configuration(&config)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;

        if self.direct {
            attach_peer_media(&pc);
        }
        let (sender, candidates) = tokio::sync::mpsc::unbounded_channel();
        self.candidates = Some(candidates);
        let ice_cb = Closure::wrap(Box::new(move |event: RtcPeerConnectionIceEvent| {
            if let Some(candidate) = event.candidate() {
                let _ = sender.send(LocalSignal::Candidate {
                    candidate: candidate.candidate(),
                    sdp_mid: candidate.sdp_mid(),
                    sdp_m_line_index: candidate.sdp_m_line_index().map(u32::from),
                });
            }
        }) as Box<dyn FnMut(RtcPeerConnectionIceEvent)>);
        pc.set_onicecandidate(Some(ice_cb.as_ref().unchecked_ref()));
        self._ice_cb = Some(ice_cb);
        self.pc = Some(pc.clone());
        Ok(pc)
    }

    fn reconcile(&self, expected: &BTreeSet<String>, refresh: &BTreeSet<String>) {
        self.remotes.borrow_mut().retain(|remote| {
            expected.contains(&remote.identity) && !refresh.contains(&remote.identity)
        });
        if let Some(handle) = self.room.borrow().as_ref()
            && let Some(callback) = self.participant_cb.borrow().as_ref()
        {
            let ids = expected.iter().map(|id| JsValue::from_str(id)).collect();
            let changed = refresh.iter().map(|id| JsValue::from_str(id)).collect();
            if livekit_shim::reconcile(handle, &ids, callback.as_ref(), &changed).is_err() {
                *self.state.borrow_mut() = TransportState::Failed;
                let _ = livekit_shim::leave(handle);
            }
        }
    }

    fn ensure_frame_key(&self) -> Result<(), RtcClientError> {
        if self.frame_key_installed {
            Ok(())
        } else {
            Err(RtcClientError::E2eeKeySourceUnauthorised)
        }
    }

    fn prepare_description(
        &mut self,
        pc: RtcPeerConnection,
        offer: Option<String>,
        ice_restart: bool,
    ) -> Result<(), RtcClientError> {
        let capture = self
            .capture_ready
            .clone()
            .ok_or(RtcClientError::FocusUnavailableForClient)?;
        if !ice_restart {
            *self.state.borrow_mut() = TransportState::Connecting;
        }
        let state = self.state.clone();
        self.local_description = Some(Box::pin(async move {
            let result = async {
                JsFuture::from(capture).await?;
                let sdp = JsFuture::from(local_description(&pc, offer.as_deref())?).await?;
                if sdp.is_null() {
                    return Ok(None);
                }
                let sdp = sdp.as_string().ok_or(JsValue::UNDEFINED)?;
                Ok::<_, JsValue>(Some(if offer.is_some() {
                    LocalSignal::Answer { sdp, ice_restart }
                } else {
                    LocalSignal::Offer { sdp, ice_restart }
                }))
            }
            .await;
            result.map_err(|_| {
                if *state.borrow() != TransportState::Closed {
                    *state.borrow_mut() = TransportState::Failed;
                }
                RtcClientError::FocusUnavailableForClient
            })
        }));
        Ok(())
    }

    /// If a LiveKit SFU room is live, drive its real publish toggle
    /// (`setMicrophoneEnabled` / `setCameraEnabled` / `setScreenShareEnabled`
    /// via the shim) and return `true`. Returns `false` when there is no SFU
    /// room (1:1 P2P path), so the caller falls back to the local track
    /// enable/disable. `kind` = "audio" | "video" | "screen".
    fn drive_sfu_mute(&self, kind: &str, muted: bool) -> Result<bool, RtcClientError> {
        let Some(handle) = self.room.borrow().clone() else {
            return Ok(false);
        };
        let promise = livekit_shim::set_muted(&handle, kind, muted)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        let state = self.state.clone();
        let room = self.room.clone();
        spawn_local(async move {
            // A rejected disable must not leave the old publisher running.
            // A late failure belongs to the exact room that issued it.
            if JsFuture::from(promise).await.is_err()
                && muted
                && room.borrow().as_ref() == Some(&handle)
                && *state.borrow() != TransportState::Closed
            {
                *state.borrow_mut() = TransportState::Failed;
                if let Ok(left) = livekit_shim::leave(&handle) {
                    let _ = JsFuture::from(left).await;
                }
            }
        });
        Ok(true)
    }
}

impl MediaTransport for WebRtcTransport {
    fn start_local_capture(&mut self) -> Result<LocalMediaState, RtcClientError> {
        let pc = self.ensure_pc()?;
        let window = web_sys::window().ok_or(RtcClientError::FocusUnavailableForClient)?;
        let media_devices = window
            .navigator()
            .media_devices()
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        let constraints = MediaStreamConstraints::new();
        constraints.set_audio(&JsValue::from_bool(self.desired_audio));
        constraints.set_video(&JsValue::from_bool(self.desired_video));
        let promise = media_devices
            .get_user_media_with_constraints(&constraints)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;

        let state = self.state.clone();
        let stream_slot = self.local_stream.clone();
        self.capture_ready = Some(wasm_bindgen_futures::future_to_promise(async move {
            let stream = JsFuture::from(promise).await?.dyn_into::<MediaStream>()?;
            if *state.borrow() == TransportState::Closed {
                for track in stream.get_tracks().iter() {
                    track.dyn_into::<web_sys::MediaStreamTrack>()?.stop();
                }
                return Err(JsValue::from_str("capture cancelled"));
            }
            for track in stream.get_tracks().iter() {
                pc.add_track_0(&track.dyn_into::<web_sys::MediaStreamTrack>()?, &stream);
            }
            *stream_slot.borrow_mut() = Some(stream);
            Ok(JsValue::UNDEFINED)
        }));

        self.local.audio_captured = self.desired_audio;
        self.local.video_captured = self.desired_video;
        Ok(self.local)
    }

    fn set_audio_muted(&mut self, muted: bool) -> Result<bool, RtcClientError> {
        // SFU path: drive the real LiveKit localParticipant publish toggle.
        if self.drive_sfu_mute("audio", muted)? {
            self.local.audio_muted = muted;
            return Ok(muted);
        }
        // P2P path: enable/disable the captured local track in place.
        if let Some(stream) = self.local_stream.borrow().as_ref() {
            for track in stream.get_audio_tracks().iter() {
                if let Ok(track) = track.dyn_into::<web_sys::MediaStreamTrack>() {
                    track.set_enabled(!muted);
                }
            }
        }
        self.local.audio_muted = muted;
        Ok(muted)
    }

    fn set_video_muted(&mut self, muted: bool) -> Result<bool, RtcClientError> {
        if self.drive_sfu_mute("video", muted)? {
            self.local.video_muted = muted;
            return Ok(muted);
        }
        if let Some(stream) = self.local_stream.borrow().as_ref() {
            for track in stream.get_video_tracks().iter() {
                if let Ok(track) = track.dyn_into::<web_sys::MediaStreamTrack>() {
                    track.set_enabled(!muted);
                }
            }
        }
        self.local.video_muted = muted;
        Ok(muted)
    }

    fn set_screen_share(&mut self, enabled: bool) -> Result<bool, RtcClientError> {
        // SFU path: drive the real LiveKit screen-share publish via the shim
        // (`localParticipant.setScreenShareEnabled`).
        self.drive_sfu_mute("screen", !enabled)?;
        self.desired_screen = enabled;
        self.local.screen_captured = enabled;
        // On the P2P path getDisplayMedia capture is driven by the platform
        // shell's screen picker; the publish toggle is reflected here and
        // surfaced to the peer via a `media_state` signal by the controller.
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
        if let Some(handle) = self.room.borrow().as_ref() {
            let identity = if participant_id.trim().is_empty() {
                self.local_identity.as_str()
            } else {
                participant_id
            };
            let promise = livekit_shim::set_e2ee_key(handle, identity, key, key_index)
                .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
            let room = handle.clone();
            let state = self.state.clone();
            spawn_local(async move {
                if JsFuture::from(promise).await.is_err()
                    && *state.borrow() != TransportState::Closed
                {
                    *state.borrow_mut() = TransportState::Failed;
                    let _ = livekit_shim::leave(&room);
                }
            });
        }
        // Retain the verified 32-byte MLS-exporter key (and the local sender
        // identity it is bound to) so the SFU path can inject it into the
        // LiveKit SenderKeyProvider under that identity once the room
        // exists. The P2P path only needs the installed flag as an offer gate.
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
        let expected = self.expected_participants.borrow().clone();
        self.reconcile(&expected, &expected);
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
        self.reconcile(&expected, &refresh);
    }

    fn connect_sfu(&mut self, session: &JoinedMediaSession) -> Result<(), RtcClientError> {
        self.ensure_frame_key()?;
        if session.connect_url.trim().is_empty() || session.backend_token.trim().is_empty() {
            return Err(RtcClientError::FocusUnavailableForClient);
        }
        self.connect_url = session.connect_url.clone();
        self.backend_token = session.backend_token.clone();
        *self.state.borrow_mut() = TransportState::Connecting;

        // Spin the real livekit-client join. The SFU path does NOT use the
        // raw RtcPeerConnection: LiveKit owns its own signaling. Everything
        // below drives genuine SDK APIs through the shim; a rejected
        // `room.connect` leaves the state out of `Connected` (fail-closed).
        let connect_url = session.connect_url.clone();
        let backend_token = session.backend_token.clone();
        let frame_key = zeroize::Zeroizing::new(self.frame_key.clone());
        let local_identity = self.local_identity.clone();
        let desired_audio = self.desired_audio;
        let desired_video = self.desired_video;
        let room_slot = self.room.clone();
        let state = self.state.clone();
        let remotes = self.remotes.clone();
        let expected = self.expected_participants.clone();
        let participant_cb_slot = self.participant_cb.clone();
        let remote_keys = self.remote_keys.clone();
        let identity_to_device = self.identity_to_device.clone();
        let key_index_slot = self.key_index.clone();
        let initial_key_index = *self.key_index.borrow();

        let servers = js_sys::JSON::parse(&self.ice_servers_json)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        let relay_only = self.relay_only;
        spawn_local(async move {
            let opts = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&opts, &"iceServers".into(), &servers);
            let _ = js_sys::Reflect::set(
                &opts,
                &"iceTransportPolicy".into(),
                &JsValue::from_str(if relay_only { "relay" } else { "all" }),
            );
            let _ = js_sys::Reflect::set(
                &opts,
                &JsValue::from_str("autoSubscribe"),
                &JsValue::from_bool(true),
            );
            let join_promise = match livekit_shim::join(&connect_url, &backend_token, &opts) {
                Ok(p) => p,
                Err(_) => {
                    *state.borrow_mut() = TransportState::Failed;
                    return;
                }
            };
            let handle = match JsFuture::from(join_promise).await {
                Ok(value) => value.as_string().unwrap_or_default(),
                Err(_) => {
                    *state.borrow_mut() = TransportState::Failed;
                    return;
                }
            };
            if handle.is_empty() {
                *state.borrow_mut() = TransportState::Failed;
                return;
            }
            if *state.borrow() == TransportState::Closed {
                if let Ok(promise) = livekit_shim::leave(&handle) {
                    let _ = JsFuture::from(promise).await;
                }
                return;
            }
            *room_slot.borrow_mut() = Some(handle.clone());

            // Inject the local sender's MLS-exporter-derived frame key into
            // LiveKit's E2EE key provider, bound to the local participant
            // identity (§8.1: keys are sender-bound, never a room-wide slot),
            // and enable room E2EE BEFORE publishing so local media is
            // encrypted from the first frame. Fail-closed: if the install does
            // not resolve, the room MUST NOT reach Connected — peers could not
            // decrypt our media otherwise.
            match livekit_shim::set_e2ee_key(
                &handle,
                &local_identity,
                &frame_key,
                initial_key_index,
            ) {
                Ok(key_promise) => {
                    if JsFuture::from(key_promise).await.is_err() {
                        *state.borrow_mut() = TransportState::Failed;
                        return;
                    }
                }
                Err(_) => {
                    *state.borrow_mut() = TransportState::Failed;
                    return;
                }
            }

            if *state.borrow() != TransportState::Connecting {
                return;
            }
            // Publish local mic/cam per desired_media (real SDK toggles).
            let media = js_sys::Object::new();
            let _ = js_sys::Reflect::set(
                &media,
                &JsValue::from_str("audio"),
                &JsValue::from_bool(desired_audio),
            );
            let _ = js_sys::Reflect::set(
                &media,
                &JsValue::from_str("video"),
                &JsValue::from_bool(desired_video),
            );
            let published = match livekit_shim::publish(&handle, &media) {
                Ok(promise) => JsFuture::from(promise).await.is_ok(),
                Err(_) => false,
            };
            if *state.borrow() != TransportState::Connecting {
                return;
            }
            if !published {
                if let Ok(promise) = livekit_shim::leave(&handle) {
                    let _ = JsFuture::from(promise).await;
                }
                *state.borrow_mut() = TransportState::Failed;
                return;
            }

            // Wire the real RoomEvent.ParticipantConnected listener. The
            // callback cross-checks each SFU identity against the durable
            // roster (MEDIA-2); unrecognised identities are dropped (their
            // stream is never surfaced) instead of trusted.
            let remotes_cb = remotes.clone();
            let expected_cb = expected.clone();
            let remote_keys_cb = remote_keys.clone();
            let identity_to_device_cb = identity_to_device.clone();
            let key_room = handle.clone();
            let cb = Closure::wrap(Box::new(move |identity: JsValue| {
                let identity = identity.as_string().unwrap_or_default();
                if cross_check_participant_id(&identity, &expected_cb.borrow()).is_err() {
                    return;
                }
                // §8.1 receiver side: derive THIS remote sender's frame key from
                // the same MLS group exporter at the same epoch, using the
                // remote's own (participant_id, device_id) context, and
                // install it under the remote identity so its frames decrypt.
                // Fail-closed: if the device_id is unknown or derivation fails,
                // skip this one remote (its frames stay undecryptable) without
                // affecting any other remote or local media.
                let Some(keys) = remote_keys_cb.borrow().clone() else {
                    return;
                };
                let Some(device) = identity_to_device_cb.borrow().get(&identity).cloned() else {
                    return;
                };
                let Ok(key) = keys.derive_remote_key(&identity, &device) else {
                    return;
                };
                let Ok(promise) = livekit_shim::set_e2ee_key(
                    &key_room,
                    &identity,
                    &key,
                    *key_index_slot.borrow(),
                ) else {
                    return;
                };
                let current_keys = remote_keys_cb.clone();
                let devices = identity_to_device_cb.clone();
                let handle = key_room.clone();
                let remotes = remotes_cb.clone();
                spawn_local(async move {
                    if JsFuture::from(promise).await.is_err()
                        || !current_keys
                            .borrow()
                            .as_ref()
                            .is_some_and(|current| Rc::ptr_eq(current, &keys))
                        || devices.borrow().get(&identity) != Some(&device)
                        || livekit_shim::admit(&handle, &identity).is_err()
                    {
                        return;
                    }
                    let mut roster = remotes.borrow_mut();
                    if !roster.iter().any(|r| r.identity == identity) {
                        roster.push(RemoteParticipant {
                            identity,
                            audio_active: true,
                            video_active: false,
                            screen_active: false,
                        });
                    }
                });
            }) as Box<dyn FnMut(JsValue)>);
            let _ = livekit_shim::on_participant(&handle, cb.as_ref().unchecked_ref());
            // Park the closure on the transport-owned shared slot so it
            // outlives this task and keeps the SDK listener attached.
            *participant_cb_slot.borrow_mut() = Some(cb);

            *state.borrow_mut() = TransportState::Connected;
        });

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
        *self.state.borrow_mut() = TransportState::Connected;
        Ok(())
    }

    fn state(&self) -> TransportState {
        if self.direct
            && *self.state.borrow() != TransportState::Failed
            && let Some(pc) = &self.pc
        {
            let state = js_sys::Reflect::get(pc, &"connectionState".into())
                .ok()
                .and_then(|s| s.as_string());
            return match state.as_deref() {
                Some("connected") => TransportState::Connected,
                Some("failed" | "disconnected") => TransportState::Failed,
                Some("closed") => TransportState::Closed,
                _ => TransportState::Connecting,
            };
        }
        *self.state.borrow()
    }

    fn remotes(&self) -> Vec<RemoteParticipant> {
        self.remotes.borrow().clone()
    }

    fn close(&mut self) {
        self.clear_frame_keys();
        self.backend_token.zeroize();
        #[cfg(feature = "spec-conformance")]
        assert!(
            self.frame_key.is_empty()
                && !self.frame_key_installed
                && self.remote_keys.borrow().is_none()
                && self.identity_to_device.borrow().is_empty()
                && self.backend_token.is_empty(),
            "closed WebRTC leg retained frame or credential material"
        );
        // Tear down the LiveKit room (SFU path) if one is live.
        if let Some(handle) = self.room.borrow_mut().take()
            && let Ok(promise) = livekit_shim::leave(&handle)
        {
            spawn_local(async move {
                let _ = JsFuture::from(promise).await;
            });
        }
        *self.participant_cb.borrow_mut() = None;
        if let Some(pc) = self.pc.take() {
            if self.direct {
                detach_peer_media(&pc);
            }
            pc.set_onicecandidate(None);
            pc.close();
        }
        self._ice_cb = None;
        if let Some(stream) = self.local_stream.borrow().as_ref() {
            for track in stream.get_tracks().iter() {
                if let Ok(track) = track.dyn_into::<web_sys::MediaStreamTrack>() {
                    track.stop();
                }
            }
        }
        *self.local_stream.borrow_mut() = None;
        self.remotes.borrow_mut().clear();
        self.candidates.take();
        self.local = LocalMediaState::default();
        *self.state.borrow_mut() = TransportState::Closed;
    }

    fn update_sfu_credentials(
        &mut self,
        session: &JoinedMediaSession,
    ) -> futures_util::future::LocalBoxFuture<'static, Result<(), RtcClientError>> {
        let promise = self.room.borrow().as_deref().and_then(|handle| {
            livekit_shim::refresh_credentials(
                handle,
                &session.backend_token,
                &ice_servers_to_json(&session.ice_config),
                session.ice_config.turn_required,
            )
            .ok()
        });
        Box::pin(async move {
            let promise = promise.ok_or(RtcClientError::FocusUnavailableForClient)?;
            JsFuture::from(promise)
                .await
                .map(|_| ())
                .map_err(|_| RtcClientError::FocusUnavailableForClient)
        })
    }

    fn update_peer_ice(
        &mut self,
        ice: &arkret_signatures::media::IceConfig,
    ) -> Result<(), RtcClientError> {
        let pc = self.ensure_pc()?;
        update_ice_servers(&pc, &ice_servers_to_json(ice), ice.turn_required)
            .map_err(|_| RtcClientError::FocusUnavailableForClient)?;
        self.prepare_description(pc, None, true)
    }

    fn answer_ice_restart(&mut self, sdp: &str) -> Result<(), RtcClientError> {
        let pc = self.ensure_pc()?;
        self.prepare_description(pc, Some(sdp.to_owned()), true)
    }

    fn begin_offer(&mut self) -> Result<(), RtcClientError> {
        if !self.direct {
            self.ensure_frame_key()?;
        }
        let pc = self.ensure_pc()?;
        self.prepare_description(pc, None, false)
    }

    fn accept_offer(&mut self, sdp: &str) -> Result<(), RtcClientError> {
        if !self.direct {
            self.ensure_frame_key()?;
        }
        if sdp.trim().is_empty() {
            return Err(RtcClientError::ParticipantBindingInvalid);
        }
        let pc = self.ensure_pc()?;
        self.prepare_description(pc, Some(sdp.to_owned()), false)
    }

    fn accept_answer(&mut self, sdp: &str) -> Result<(), RtcClientError> {
        if sdp.trim().is_empty() {
            return Err(RtcClientError::ParticipantBindingInvalid);
        }
        let pc = self.ensure_pc()?;
        let state = self.state.clone();
        let remote_sdp = sdp.to_owned();
        spawn_local(async move {
            if JsFuture::from(apply_remote_answer(&pc, &remote_sdp))
                .await
                .is_ok()
            {
                *state.borrow_mut() = TransportState::Connected;
            } else {
                *state.borrow_mut() = TransportState::Failed;
            }
        });
        Ok(())
    }

    fn add_remote_candidate(
        &mut self,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_m_line_index: Option<u32>,
    ) -> Result<(), RtcClientError> {
        if candidate.trim().is_empty() {
            return Err(RtcClientError::ParticipantBindingInvalid);
        }
        let pc = self.ensure_pc()?;
        let init = RtcIceCandidateInit::new(candidate);
        init.set_sdp_mid(sdp_mid);
        if let Some(index) = sdp_m_line_index {
            init.set_sdp_m_line_index(Some(
                u16::try_from(index).map_err(|_| RtcClientError::ParticipantBindingInvalid)?,
            ));
        }
        let ice =
            RtcIceCandidate::new(&init).map_err(|_| RtcClientError::ParticipantBindingInvalid)?;
        add_remote_candidate(&pc, &ice);
        Ok(())
    }

    fn take_candidates(&mut self) -> Option<CandidateReceiver> {
        self.candidates.take()
    }

    fn drain_local_signals(
        &mut self,
    ) -> futures_util::future::LocalBoxFuture<'static, Result<Vec<LocalSignal>, RtcClientError>>
    {
        let description = self.local_description.take();
        Box::pin(async move {
            match description {
                Some(description) => Ok(description.await?.into_iter().collect()),
                None => Ok(Vec::new()),
            }
        })
    }
}

impl Drop for WebRtcTransport {
    fn drop(&mut self) {
        if *self.state.borrow() != TransportState::Closed {
            self.close();
        }
    }
}

/// Build the JSON `iceServers` array web-sys's `RtcConfiguration` expects
/// from the verified [`arkret_sdk::IceConfig`].
fn ice_servers_to_json(ice: &arkret_signatures::media::IceConfig) -> String {
    let entries: Vec<serde_json::Value> = ice
        .ice_servers
        .iter()
        .map(|server| {
            let mut obj = serde_json::json!({ "urls": server.urls });
            if let Some(username) = &server.username {
                obj["username"] = serde_json::Value::String(username.clone());
            }
            if let Some(credential) = &server.credential {
                obj["credential"] = serde_json::Value::String(credential.clone());
            }
            obj
        })
        .collect();
    serde_json::Value::Array(entries).to_string()
}

#[wasm_bindgen(module = "/assets/rtc_peer.js")]
extern "C" {
    #[wasm_bindgen(js_name = attachPeerMedia)]
    fn attach_peer_media(pc: &RtcPeerConnection);
    #[wasm_bindgen(js_name = detachPeerMedia)]
    fn detach_peer_media(pc: &RtcPeerConnection);
    #[wasm_bindgen(catch, js_name = updateIceServers)]
    fn update_ice_servers(
        pc: &RtcPeerConnection,
        servers: &str,
        relay: bool,
    ) -> Result<(), JsValue>;
    #[wasm_bindgen(js_name = applyRemoteAnswer)]
    fn apply_remote_answer(pc: &RtcPeerConnection, sdp: &str) -> js_sys::Promise;
    #[wasm_bindgen(js_name = addRemoteCandidate)]
    fn add_remote_candidate(pc: &RtcPeerConnection, ice: &RtcIceCandidate);
    #[wasm_bindgen(js_name = localDescription, catch)]
    fn local_description(
        pc: &RtcPeerConnection,
        remote_offer: Option<&str>,
    ) -> Result<js_sys::Promise, JsValue>;
}
