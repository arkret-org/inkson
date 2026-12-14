//! Cross-platform WebRTC transport for Arkret calls.
//!
//! The web build owns browser RtcPeerConnection and the genuine LiveKit SDK.
//! The native Glory/Blitz window owns a private, bounded pipe to a separate Wry
//! media process running the same bundled LiveKit SDK. Room connection, local
//! publication, sender-bound MLS keys, and MEDIA-2 roster admission remain real.
//! Desktop P2P stays fail-closed with DesktopMediaUnavailable; it has no native
//! RtcPeerConnection and never fabricates SDP, ICE, participants, or connection.
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::media::rtc::{JoinedMediaSession, PerSenderFrameKeys, RtcClientError};

#[cfg(target_arch = "wasm32")]
pub mod livekit_shim;
#[cfg(not(target_arch = "wasm32"))]
pub mod native;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_host;
#[cfg(target_arch = "wasm32")]
pub mod web;

/// A remote participant the transport has observed connecting. The
/// `identity` is the SFU-local participant identity; before a remote is
/// surfaced to the UI it MUST be cross-checked against
/// the effective `ak.component.call.roster.v1` OR-Set (MEDIA-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteParticipant {
    pub identity: String,
    pub audio_active: bool,
    pub video_active: bool,
    pub screen_active: bool,
}

/// One SDP / ICE signaling frame produced by the transport that the call
/// controller must relay to the peer over the `ak.call.signal` ephemeral
/// channel (1:1 P2P path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalSignal {
    Offer {
        ice_restart: bool,
        sdp: String,
    },
    Answer {
        ice_restart: bool,
        sdp: String,
    },
    Candidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_m_line_index: Option<u32>,
    },
}

/// Connection lifecycle of the transport, mirrored into the call FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportState {
    Idle,
    Connecting,
    Connected,
    Failed,
    Closed,
}

/// Local capture / publish state the transport maintains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalMediaState {
    pub audio_captured: bool,
    pub video_captured: bool,
    pub screen_captured: bool,
    pub audio_muted: bool,
    pub video_muted: bool,
}

/// The platform-agnostic transport surface the call controller drives.
///
/// Implementations are NOT `Send`/`Sync`: the wasm backend holds
/// `RtcPeerConnection` JS handles that are single-threaded, and the UI host
/// drives everything on one task per platform. Callers keep the transport
/// in a `Rc`/component-local handle, never across threads.
pub trait MediaTransport {
    /// Capture local microphone / camera per the joined session's
    /// `desired_media`. Returns the resulting capture state.
    fn start_local_capture(&mut self) -> Result<LocalMediaState, RtcClientError>;

    /// Toggle the local audio publish (mute / unmute). Returns the new
    /// muted flag.
    fn set_audio_muted(&mut self, muted: bool) -> Result<bool, RtcClientError>;

    /// Toggle the local video publish.
    fn set_video_muted(&mut self, muted: bool) -> Result<bool, RtcClientError>;

    /// Start / stop screen-share capture (`getDisplayMedia`). Returns the
    /// new screen-capture flag.
    fn set_screen_share(&mut self, enabled: bool) -> Result<bool, RtcClientError>;

    /// Install the local sender's MLS-exporter-derived SFrame frame key into
    /// the transport's E2EE keyprovider for `epoch_id`, bound to the local
    /// `participant_id` (`media-service-binding.md` §8.1: the frame key is
    /// sender-bound, so it is installed under the sender's own identity, never a
    /// room-wide slot). MUST reject any 0-length / non-32-byte key (the only
    /// valid source is [`crate::media::rtc::join_call_media`]) and MUST enforce
    /// strictly monotonic `epoch_id` progression across rotations. Failing to
    /// install MUST fail closed — the call MUST NOT reach `Connected`.
    fn install_frame_key(
        &mut self,
        participant_id: &str,
        epoch_id: u64,
        key: &[u8],
    ) -> Result<(), RtcClientError>;

    /// Provide the per-sender remote frame-key deriver plus the
    /// `participant_id → device_id` map read from the verified
    /// `ak.component.call.roster.v1` effective OR-Set. When a remote sender connects, the
    /// transport derives that sender's frame key (same MLS group exporter, same
    /// epoch, the remote's own `(participant_id, device_id)` context) and
    /// installs it under the remote's identity — which is the only way the
    /// receiver can decrypt that sender's frames. Default no-op: the 1:1 P2P
    /// path has a single shared peer and does not use SFU per-sender keys.
    fn set_remote_key_source(
        &mut self,
        _keys: Rc<PerSenderFrameKeys>,
        _identity_to_device: BTreeMap<String, String>,
    ) {
    }

    /// Explicitly evict cached local and remote SFrame keys before pausing,
    /// closing, or rekeying after membership changes or reconnects.
    fn clear_frame_keys(&mut self);

    /// Seed the expected effective call-roster SFU-local identity
    /// set BEFORE [`Self::connect_sfu`], so the SFU's asynchronous
    /// `ParticipantConnected` events (delivered by the LiveKit SDK on the web
    /// backend) can be cross-checked fail-closed (MEDIA-2) against the durable
    /// roster without a synchronous controller round-trip. Default is a no-op:
    /// the native backend has no SFU path, and the 1:1 P2P path does not use
    /// SFU participant events.
    fn set_expected_participants(&mut self, _expected: &BTreeSet<String>) {}

    fn update_roster(&mut self, devices: BTreeMap<String, String>) {
        self.set_expected_participants(&devices.into_keys().collect());
    }

    /// Connect to the SFU room described by the joined session (group
    /// calls). Drives state to [`TransportState::Connecting`].
    fn connect_sfu(&mut self, session: &JoinedMediaSession) -> Result<(), RtcClientError>;

    /// Cross-check an SFU `ParticipantConnected` identity against the
    /// durable `ak.component.call.roster.v1` effective set, and on success register
    /// the remote. Fail-closed on an unrecognised identity (MEDIA-2).
    fn on_participant_connected(
        &mut self,
        identity: &str,
        expected: &BTreeSet<String>,
    ) -> Result<(), RtcClientError>;

    /// Current connection state.
    fn state(&self) -> TransportState;

    /// Current remote roster (cross-checked participants only).
    fn remotes(&self) -> Vec<RemoteParticipant>;

    /// Tear down all peer connections / room sessions and release local
    /// media.
    fn close(&mut self);

    // ── 1:1 P2P path ────────────────────────────────────────────────
    //
    // SDP creation in the browser is promise-based, so offer/answer
    // generation is kicked off here and the resulting description is
    // delivered asynchronously through [`MediaTransport::drain_local_signals`]
    // alongside gathered ICE candidates. Both backends use the same model
    // so the call controller's relay loop is platform-agnostic.

    /// Install the refreshed issuer token and renegotiate with fresh home TURN credentials.
    fn update_sfu_credentials(
        &mut self,
        _session: &JoinedMediaSession,
    ) -> futures_util::future::LocalBoxFuture<'static, Result<(), RtcClientError>> {
        Box::pin(async { Err(RtcClientError::FocusUnavailableForClient) })
    }

    fn update_peer_ice(
        &mut self,
        _ice: &arkret_signatures::media::IceConfig,
    ) -> Result<(), RtcClientError> {
        Err(RtcClientError::FocusUnavailableForClient)
    }

    fn answer_ice_restart(&mut self, sdp: &str) -> Result<(), RtcClientError> {
        self.accept_offer(sdp)
    }

    /// Generate the initial SDP offer and expose it through the local signal queue.
    fn begin_offer(&mut self) -> Result<(), RtcClientError>;

    /// Apply the peer's SDP offer and begin producing the answer. The
    /// answer surfaces via [`Self::drain_local_signals`].
    fn accept_offer(&mut self, sdp: &str) -> Result<(), RtcClientError>;

    /// Apply the peer's SDP answer to a previously created offer.
    fn accept_answer(&mut self, sdp: &str) -> Result<(), RtcClientError>;

    /// Apply a remote ICE candidate.
    fn add_remote_candidate(
        &mut self,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_m_line_index: Option<u32>,
    ) -> Result<(), RtcClientError>;

    fn take_candidates(&mut self) -> Option<tokio::sync::mpsc::UnboundedReceiver<LocalSignal>> {
        None
    }

    /// Drain locally-produced signaling (SDP offer/answer + gathered ICE
    /// candidates) that the controller must relay to the peer over
    /// `ak.call.signal`. Returns an empty vec when nothing is pending.
    fn drain_local_signals(
        &mut self,
    ) -> futures_util::future::LocalBoxFuture<'static, Result<Vec<LocalSignal>, RtcClientError>>;
}

/// Construct the platform transport. Web build returns the `web-sys`
/// backend; native build returns the desktop backend.
pub fn new_transport(session: &JoinedMediaSession) -> Box<dyn MediaTransport> {
    #[cfg(target_arch = "wasm32")]
    {
        Box::new(web::WebRtcTransport::new(session))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Box::new(native::NativeRtcTransport::new(session))
    }
}

pub fn new_peer_transport(
    ice: &arkret_signatures::media::IceConfig,
    desired: crate::media::rtc::DesiredMedia,
) -> Result<Box<dyn MediaTransport>, RtcClientError> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok(Box::new(web::WebRtcTransport::peer(ice, desired)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (ice, desired);
        Err(RtcClientError::FocusUnavailableForClient)
    }
}

/// SFrame frame-key guard: the key MUST be exactly the 32-byte
/// MLS-exporter output. Anything else is rejected with
/// `e2ee_key_source_unauthorised`. Used by the wasm (web) backend, which is
/// the only target with a real media transport this milestone; the native
/// desktop SFU backend enforces the same provenance before starting its host.
#[cfg_attr(all(not(target_arch = "wasm32"), not(test)), allow(dead_code))]
pub(crate) fn ensure_valid_frame_key(key: &[u8]) -> Result<(), RtcClientError> {
    if key.len() == arkret_crypto::sframe::MEDIA_KEY_LEN {
        Ok(())
    } else {
        Err(RtcClientError::E2eeKeySourceUnauthorised)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_key_guard_requires_32_bytes() {
        assert!(ensure_valid_frame_key(&[0u8; 32]).is_ok());
        assert_eq!(
            ensure_valid_frame_key(&[0u8; 16]).unwrap_err(),
            RtcClientError::E2eeKeySourceUnauthorised
        );
        assert!(ensure_valid_frame_key(&[]).is_err());
    }

    #[test]
    fn local_media_state_default_is_uncaptured() {
        let state = LocalMediaState::default();
        assert!(!state.audio_captured);
        assert!(!state.video_captured);
        assert!(!state.audio_muted);
    }
}
