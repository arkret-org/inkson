#[test]
fn first_lease_can_arrive_on_the_next_refresh_only_for_the_pending_call() {
    use std::time::Duration;

    use super::{CallStage, initial_lease_poll_allowed};

    let poll = |selected, stage, seconds| {
        initial_lease_poll_allowed("first", selected, stage, Duration::from_secs(seconds))
    };
    for seconds in [0, 12, 25, 30, 31] {
        assert!(poll("first", CallStage::OutgoingRinging, seconds));
        assert!(poll("first", CallStage::Connecting, seconds));
        assert!(!poll("first", CallStage::Ended, seconds));
        assert!(!poll("second", CallStage::Connecting, seconds));
    }
    assert!(!poll("first", CallStage::Connecting, 35));
}

#[test]
fn verified_refresh_only_updates_watchers_of_its_own_leg() {
    let first = arkret_wire::StreamCommitId::from_digest([1; 32]);
    let second = arkret_wire::StreamCommitId::from_digest([2; 32]);
    let leg = super::MediaLeg::new(7, first.clone());
    let watcher = leg.clone();
    let redial = super::MediaLeg::new(7, first.clone());
    let grant = arkret_sdk::CallInvitationMedia {
        audio: true,
        video: false,
        screen: false,
    };
    leg.0
        .borrow_mut()
        .adopt_verified(7, second.clone(), grant.clone());
    assert_eq!(watcher.0.borrow().join(7), Some(&second));
    let mut slot = Some(leg.clone());
    super::MediaLeg::replace(&mut slot, Some(redial.clone()));
    assert_eq!(
        leg.0.borrow_mut().adopt_verified(7, second, grant),
        super::LeaseEffect::Close
    );
    assert!(watcher.0.borrow().join(7).is_none());
    assert_eq!(redial.0.borrow().join(7), Some(&first));
}

#[test]
fn recording_and_transcription_states_cover_full_g03_2032_lifecycle() {
    use arkret_sdk::{CallCaptureResultStatus, CallId, CallRecordingId, RecordingCaptureKind};
    use garth::call_capture::{CapturePhase, CaptureSegment, CaptureState};

    assert_eq!(CaptureState::default().phase(), CapturePhase::Off);
    for kind in [
        RecordingCaptureKind::Recording,
        RecordingCaptureKind::Transcript,
    ] {
        let segment = CaptureSegment {
            epoch: 7,
            call: CallId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [12; 32],
            )),
            kind,
            id: CallRecordingId::new("segment-a").unwrap(),
        };
        let mut state = CaptureState::pending(segment.clone());
        assert_eq!(state.phase(), CapturePhase::Pending);
        assert!(state.is_active_capture());
        assert!(state.committed_start(&segment));
        assert_eq!(state.phase(), CapturePhase::Active);
        assert!(state.is_active_capture());
        assert!(state.committed_stop(&segment));
        assert_eq!(state.phase(), CapturePhase::Stopped);
        assert!(!state.is_active_capture());
        for (result, phase) in [
            (CallCaptureResultStatus::Ready, CapturePhase::Ready),
            (CallCaptureResultStatus::Failed, CapturePhase::Failed),
        ] {
            let mut terminal = state.clone();
            assert!(terminal.observe_artifact(&segment, result));
            assert_eq!(terminal.phase(), phase);
            assert!(!terminal.is_active_capture());
        }
    }
}
