use std::cell::RefCell;
use std::rc::Rc;

use crate::rtc_transport::MediaTransport;

/// Client-side call lifecycle FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallStage {
    Idle,
    IncomingRinging,
    OutgoingRinging,
    Connecting,
    Active,
    Ended,
}

impl CallStage {
    pub fn as_str(self) -> &'static str {
        match self {
            CallStage::Idle => "idle",
            CallStage::IncomingRinging | CallStage::OutgoingRinging => "ringing",
            CallStage::Connecting => "connecting",
            CallStage::Active => "active",
            CallStage::Ended => "ended",
        }
    }
}

/// Recording marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordingState {
    Off,
    Pending,
    Recording,
    Stopped,
    Ready,
    Failed,
}

impl RecordingState {
    pub fn as_data_state(self) -> &'static str {
        match self {
            RecordingState::Off => "off",
            RecordingState::Pending => "pending",
            RecordingState::Recording => "recording",
            RecordingState::Stopped => "stopped",
            RecordingState::Ready => "ready",
            RecordingState::Failed => "failed",
        }
    }

    pub fn is_active_capture(self) -> bool {
        matches!(self, RecordingState::Pending | RecordingState::Recording)
    }
}

/// Transcript capture marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptionState {
    Off,
    Pending,
    Transcribing,
    Stopped,
    Ready,
    Failed,
}

impl TranscriptionState {
    pub fn as_data_state(self) -> &'static str {
        match self {
            TranscriptionState::Off => "off",
            TranscriptionState::Pending => "pending",
            TranscriptionState::Transcribing => "transcribing",
            TranscriptionState::Stopped => "stopped",
            TranscriptionState::Ready => "ready",
            TranscriptionState::Failed => "failed",
        }
    }

    pub fn is_active_capture(self) -> bool {
        matches!(
            self,
            TranscriptionState::Pending | TranscriptionState::Transcribing
        )
    }
}

/// Roster entry for the participant grid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallParticipantView {
    pub actor_id: String,
    pub device_id: Option<String>,
    pub display_name: String,
    pub muted: bool,
    pub speaking: bool,
    pub screen_sharing: bool,
}

/// Boxed platform transport kept behind `Rc<RefCell<…>>` so the
/// component can drive its synchronous methods from event handlers while
/// the `!Send` JS handles (wasm) stay on the single UI task.
pub(super) type SharedTransport = Rc<RefCell<Box<dyn MediaTransport>>>;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum CallStartMode {
    P2p,
    Sfu,
}
