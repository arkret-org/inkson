//! Browser acceptance host for an already connected SFU call.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use glory::prelude::*;
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use super::media::{
    SfuMediaControls, connect_recovered_sfu, prepare_sfu_epoch_change, wait_for_media,
};
use super::surface::{CallSurface, Callbacks};
use super::types::{CallStage, RecordingState, TranscriptionState};
use crate::media::rtc::{DesiredMedia, JoinedMediaSession};
use crate::presentation::{BootState, InksonContext, SharedStateStore};

type CaptureObserver = Box<dyn Fn(&str) -> bool>;

#[wasm_bindgen(js_name = observeCallCaptureFixture)]
pub fn observe_call_capture_fixture(event: &str) -> bool {
    CAPTURE.with(|slot| slot.borrow().as_ref().is_some_and(|observe| observe(event)))
}

thread_local! {
    static CAPTURE: RefCell<Option<CaptureObserver>> = const { RefCell::new(None) };
    static APP: RefCell<Option<glory::web::WebApp>> = const { RefCell::new(None) };
    static NEXT: RefCell<Option<zeroize::Zeroizing<Vec<u8>>>> = const {RefCell::new(None)};
    static CUT: Cell<MediaCut> = const { Cell::new(MediaCut { epoch: 1, covered: true }) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct MediaCut {
    epoch: u64,
    covered: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    url: String,
    token: String,
    participant: String,
    original_key: Vec<u8>,
}

#[wasm_bindgen(js_name = observeCallRecoveryEpoch)]
pub fn observe_call_recovery_epoch(epoch: u32, covered: bool) {
    assert!(!covered, "covered cuts require synchronized frame material");
    NEXT.with(|slot| slot.borrow_mut().take());
    CUT.set(MediaCut {
        epoch: u64::from(epoch),
        covered,
    });
}

#[wasm_bindgen(js_name = installCallRecoveryEpoch)]
pub fn install_call_recovery_epoch(epoch: u32, key: Vec<u8>) -> Result<(), JsValue> {
    let pending = CUT.get();
    if pending.covered || pending.epoch != u64::from(epoch) || key.len() != 32 {
        return Err(JsValue::from_str("unexpected recovery epoch or key length"));
    }
    NEXT.with(|slot| *slot.borrow_mut() = Some(zeroize::Zeroizing::new(key)));
    CUT.set(MediaCut {
        covered: true,
        ..pending
    });
    Ok(())
}

#[wasm_bindgen(js_name = mountCallRecoveryFixture)]
pub fn mount_call_recovery_fixture(root: web_sys::Element, options: &str) -> Result<(), JsValue> {
    let options: Options =
        serde_json::from_str(options).map_err(|error| JsValue::from_str(&error.to_string()))?;
    // The host accepts only the isolated loopback SFU used by the browser probe.
    let url =
        url::Url::parse(&options.url).map_err(|error| JsValue::from_str(&error.to_string()))?;
    if url.scheme() != "ws" || url.host_str() != Some("127.0.0.1") {
        return Err(JsValue::from_str(
            "call recovery fixture requires a loopback SFU",
        ));
    }
    APP.with(|app| app.borrow_mut().take());
    NEXT.with(|slot| slot.borrow_mut().take());
    CUT.set(MediaCut {
        epoch: 1,
        covered: true,
    });
    root.set_inner_html("");
    let app = glory::web::launch_with(root, move |scope| fixture(scope, options))
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    crate::presentation::host::prioritize_browser_styles()?;
    APP.with(|slot| *slot.borrow_mut() = Some(app));
    Ok(())
}

fn fixture(scope: &Scope, options: Options) -> crate::presentation::View {
    let session = session(&options);
    let transport = Rc::new(RefCell::new(crate::rtc_transport::new_transport(&session)));
    let config_store = crate::config::LocalConfigStore::default();
    let context = InksonContext::new(
        scope,
        BootState {
            config: config_store.load(),
            config_store,
            state_store: SharedStateStore::new(crate::LocalStateStore::default()),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        crate::routes::Route::Dashboard,
        |_| Box::pin(std::future::pending()),
    );
    let stage = scope.cage(CallStage::Connecting);
    let status = scope.cage("connecting".to_owned());
    let last_error = scope.cage(String::new());
    let active_call = scope.cage(session.call_id.clone());
    let mic_muted = scope.cage(false);
    let camera_on = scope.cage(false);
    let screen_sharing = scope.cage(false);
    let controls = SfuMediaControls {
        active_call,
        stage,
        status,
        mic_muted,
        camera_on,
        screen_sharing,
    };
    let cleanup = transport.clone();
    let _ = scope.on_cleanup(move || cleanup.borrow_mut().close());
    // The loopback fixture supplies capture acknowledgements. It does not
    // grant capture permissions or submit events on a user's behalf.
    let recording = scope.cage(RecordingState::Off);
    let transcription = scope.cage(TranscriptionState::Off);
    let pending_capture = scope.cage(None::<String>);
    let mut callbacks = Callbacks::default();
    callbacks.add("call-record-button", move || {
        if recording.get().is_active_capture() {
            recording.revise(|state| *state = RecordingState::Stopped);
        } else {
            pending_capture.revise(|kind| *kind = Some("recording".into()));
        }
    });
    callbacks.add("call-transcribe-button", move || {
        if transcription.get().is_active_capture() {
            transcription.revise(|state| *state = TranscriptionState::Stopped);
        } else {
            pending_capture.revise(|kind| *kind = Some("transcript".into()));
        }
    });
    callbacks.add("call-capture-cancel-button", move || {
        pending_capture.revise(|kind| *kind = None)
    });
    callbacks.add("call-capture-confirm-button", move || {
        match pending_capture.get().as_deref() {
            Some("recording") => recording.revise(|state| *state = RecordingState::Pending),
            Some("transcript") => {
                transcription.revise(|state| *state = TranscriptionState::Pending)
            }
            _ => return,
        }
        pending_capture.revise(|kind| *kind = None);
    });
    CAPTURE.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |event| {
            match event {
                "recording" if recording.get() == RecordingState::Pending => {
                    recording.revise(|state| *state = RecordingState::Recording)
                }
                "transcript" if transcription.get() == TranscriptionState::Pending => {
                    transcription.revise(|state| *state = TranscriptionState::Transcribing)
                }
                "ready" if recording.get() == RecordingState::Stopped => {
                    recording.revise(|state| *state = RecordingState::Ready)
                }
                "failed" if transcription.get() == TranscriptionState::Stopped => {
                    transcription.revise(|state| *state = TranscriptionState::Failed)
                }
                _ => return false,
            }
            true
        }))
    });
    let _ = scope.on_cleanup(|| CAPTURE.with(|slot| *slot.borrow_mut() = None));
    let realm_id = session.realm_id.clone();
    let actor_id = session.actor_id.to_string();
    let device_id = session.device_id.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if let Err(error) = run(transport, controls, session).await
            && last_error.try_get().is_ok()
        {
            last_error.revise(|value| *value = format!("{error:?}"));
        }
    });
    super::surface::surface(
        scope,
        context,
        CallSurface {
            chat_mode: None,
            can_confirm_leave: scope.bond(|| false),
            outgoing: true,
            stage,
            status,
            last_error,
            mic_muted,
            camera_on,
            screen_sharing,
            recording,
            transcription,
            pending_capture,
            participants: scope.cage(vec![]),
            active_call_id: active_call,
            active_realm: scope.cage(realm_id),
            peer_input: scope.cage(String::new()),
            group_input: scope.cage(String::new()),
            want_video_signal: scope.cage(false),
            media_plaintext_confirmed: scope.cage(false),
            call_seq: scope.cage(0),
        },
        callbacks,
        scope.bond(|| false),
        actor_id,
        device_id,
    )
}

async fn run(
    transport: super::types::SharedTransport,
    controls: SfuMediaControls,
    mut session: JoinedMediaSession,
) -> Result<(), crate::media::rtc::RtcClientError> {
    {
        let mut original = transport.borrow_mut();
        original.install_frame_key(
            &session.participant_id,
            session.epoch_id,
            &session.frame_key,
        )?;
        original.connect_sfu(&session)?;
    }
    use zeroize::Zeroize as _;
    session.frame_key.zeroize();
    wait_for_media(&transport).await?;
    controls.stage.revise(|value| *value = CallStage::Active);
    controls
        .status
        .revise(|value| *value = "connected".to_owned());
    let mut paused = false;
    while controls.active_call.try_get().is_ok() {
        crate::runtime_helpers::sleep_for(Duration::from_millis(100)).await;
        if controls.active_call.try_get().is_err() {
            break;
        }
        let cut = CUT.get();
        if !prepare_sfu_epoch_change(
            &transport,
            &controls,
            &mut paused,
            session.epoch_id,
            cut.epoch,
            cut.covered,
            false,
        ) {
            continue;
        }
        let mut next = session.clone();
        next.epoch_id = cut.epoch;
        let Some(key) = NEXT.with(|slot| slot.borrow_mut().take()) else {
            continue;
        };
        next.frame_key = key;
        if connect_recovered_sfu(
            &transport,
            &controls,
            &next,
            |_| {},
            || CUT.get() == cut && controls.active_call.try_get().is_ok(),
        )
        .await?
        {
            next.frame_key.zeroize();
            session = next;
            paused = false;
        }
    }
    Ok(())
}

fn session(options: &Options) -> JoinedMediaSession {
    let realm_id = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [17; 32],
    ));
    let call_id = arkret_sdk::CallId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [19; 32],
    ));
    let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    let now = arkret_canonical::Timestamp::now();
    JoinedMediaSession {
        backend_kind: "livekit".to_owned(),
        focus_id: "fixture-focus".to_owned(),
        connect_url: options.url.clone(),
        backend_token: options.token.clone(),
        participant_id: options.participant.clone(),
        participant_binding: arkret_sdk::CallMediaParticipantBinding {
            signature: String::new(),
            issuer_kid: arkret_sdk::DidUrl::new("did:web:media.example#key-1").unwrap(),
            expires_at: now + jiff::SignedDuration::from_mins(5),
        },
        device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
        actor_id: actor_id.clone(),
        ice_config: arkret_sdk::IceConfig {
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            endpoint: arkret_wire::EndpointId::Device {
                device_id: "ak:device:01904100-0000-7000-8000-000000000005"
                    .parse()
                    .unwrap(),
            },
            call_id: call_id.clone(),
            actor_id,
            ice_servers: vec![],
            issued_at: now,
            ttl_ms: 300_000,
            refresh_lead_ms: 60_000,
            turn_required: false,
        },
        frame_key: zeroize::Zeroizing::new(options.original_key.clone()),
        desired_media: DesiredMedia {
            audio: true,
            video: false,
            screen: false,
        },
        realm_id: realm_id.to_string(),
        call_id: call_id.to_string(),
        epoch_id: 1,
    }
}
