//! Browser acceptance host for an already connected SFU call.
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use arkret_wire::{MlsGroupValue, ScopeRef};
use garth::call_capture::{CaptureSegment, CaptureState};
use glory::prelude::*;
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use super::media::{
    MediaControls, connect_recovered_sfu, prepare_sfu_epoch_change, wait_for_media,
};
use super::surface::{CallSurface, Callbacks};
use super::types::CallStage;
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
    static CUT: RefCell<Option<MlsGroupValue>> = const {RefCell::new(None)};
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    url: String,
    token: String,
    participant: String,
    original_key: Vec<u8>,
    group: MlsGroupValue,
}

fn read_group(json: &str) -> Result<MlsGroupValue, JsValue> {
    serde_json::from_str(json).map_err(|_| JsValue::from_str("invalid synchronized group"))
}

#[wasm_bindgen(js_name = observeCallRecoveryEpoch)]
pub fn observe_call_recovery_epoch(json: &str) -> Result<(), JsValue> {
    let next = read_group(json)?;
    CUT.with_borrow_mut(|slot| {
        let old = slot.as_ref().ok_or("missing group")?;
        let mut expected = old.clone();
        expected.current_key_access_revision = next.current_key_access_revision;
        if next != expected || next.current_key_access_revision <= old.current_key_access_revision {
            return Err(JsValue::from_str("invalid pending group"));
        }
        NEXT.with_borrow_mut(Option::take);
        *slot = Some(next);
        Ok(())
    })
}

/// Resume from a synthetic *pending* checkpoint. No accepted epoch or
/// replacement frame material is supplied by the JavaScript host.
#[wasm_bindgen(js_name = syncCallRecovery)]
pub async fn sync_call_recovery(base: String, packet: Vec<u8>) -> Result<(), JsValue> {
    use arkret_crypto::sframe::{FrameKeyContext, derive_frame_key};
    use arkret_sdk::{ArkretMlsGroup, CommittedEventFullView, MlsEndpointIdentity};
    let pending = CUT.with_borrow(Clone::clone).ok_or("missing group")?;
    if pending.covered_key_access_revision >= pending.current_key_access_revision {
        return Err("missing pending exclusion".into());
    }
    let (first, checkpoint, participant_id, focus_handle): (
        CommittedEventFullView,
        arkret_models_crypto::MlsGroupStateRecord,
        arkret_wire::RtcParticipantId,
        String,
    ) = serde_json::from_slice(&zeroize::Zeroizing::new(packet))
        .map_err(|_| "invalid pending fixture")?;
    let ScopeRef::Call {
        parent_scope,
        call_id,
    } = &pending.effective_scope
    else {
        return Err("expected call".into());
    };
    let MlsEndpointIdentity::HumanDevice { device_id, .. } = &checkpoint.endpoint else {
        return Err("expected sender device".into());
    };
    let mut group = ArkretMlsGroup::restore_from_state_record(&checkpoint)
        .map_err(|_| "cannot reopen pending group")?;
    if !group.has_pending_commit()
        || group.scope() != &pending.effective_scope
        || group.epoch() != pending.epoch
        || first.event.event_id != pending.current_mls_commit_event_ref
    {
        return Err("wrong pending checkpoint".into());
    }
    let (accepted, next) = crate::mls::runtime::browser_call_rotation_sync(&base, &first, &pending)
        .await
        .map_err(|message| JsValue::from_str(&format!("call sync rejected: {message}")))?;
    group
        .install_accepted_commit(&accepted, &pending)
        .map_err(|_| "cannot install synchronized commit")?;
    let tree = group
        .ratchet_tree()
        .map_err(|_| "cannot read installed tree")?;
    let bytes = arkret_sdk::base64url_decode(&tree).map_err(|_| "invalid installed tree")?;
    if group.epoch() != next.epoch
        || arkret_sdk::BlobRef::from_bytes(&bytes) != next.public_tree_ref
    {
        return Err("installed group differs from verified current".into());
    }
    let key = derive_frame_key(
        &group,
        &FrameKeyContext::Focus {
            scope_ref: parent_scope.as_ref().clone(),
            call_id: call_id.clone(),
            focus_handle,
            epoch_id: next.epoch,
            participant_id,
            endpoint: arkret_wire::EndpointId::Device {
                device_id: device_id.clone(),
            },
        },
    )
    .map_err(|_| "cannot export synchronized frame key")?;
    CUT.with_borrow_mut(|slot| {
        if slot.as_ref() != Some(&pending) {
            return Err("obsolete call recovery".into());
        }
        NEXT.with_borrow_mut(|material| *material = Some(key));
        *slot = Some(next);
        Ok(())
    })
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
    if options.original_key.len() != 32
        || options.group.covered_key_access_revision != options.group.current_key_access_revision
        || !matches!(&options.group.effective_scope,ScopeRef::Call{parent_scope,..} if matches!(parent_scope.as_ref(),ScopeRef::Realm{..}))
    {
        return Err(JsValue::from_str("invalid initial group"));
    }
    CUT.with_borrow_mut(|slot| *slot = Some(options.group.clone()));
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
    let controls = MediaControls {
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
    use arkret_sdk::{CallCaptureResultStatus, RecordingCaptureKind};
    let recording = scope.cage(CaptureState::default());
    let transcription = scope.cage(CaptureState::default());
    let pending_capture = scope.cage(None::<String>);
    let mut callbacks = Callbacks::default();
    let axis = move |name: &str| match name {
        "recording" => Some((recording, RecordingCaptureKind::Recording)),
        "transcript" => Some((transcription, RecordingCaptureKind::Transcript)),
        _ => None,
    };
    for (button, name) in [
        ("call-record-button", "recording"),
        ("call-transcribe-button", "transcript"),
    ] {
        callbacks.add(button, move || {
            let Some((slot, _)) = axis(name) else {
                return;
            };
            let mut current = slot.get();
            if current.is_active_capture() {
                if let Some(segment) = current.segment().cloned() {
                    current.committed_stop(&segment);
                    slot.revise(|state| *state = current);
                }
            } else {
                pending_capture.revise(|value| *value = Some(name.into()));
            }
        });
    }
    callbacks.add("call-capture-cancel-button", move || {
        pending_capture.revise(|kind| *kind = None)
    });
    let capture_call = session.ice_config.call_id.clone();
    callbacks.add("call-capture-confirm-button", move || {
        let Some(name) = pending_capture.get() else {
            return;
        };
        let Some((slot, kind)) = axis(&name) else {
            return;
        };
        let Ok(id) = arkret_sdk::CallRecordingId::new(format!(
            "fixture-{name}-{}",
            crate::operation::uuid_v7()
        )) else {
            return;
        };
        slot.revise(|state| {
            *state = CaptureState::pending(CaptureSegment {
                epoch: 1,
                call: capture_call.clone(),
                kind,
                id,
            })
        });
        pending_capture.revise(|kind| *kind = None);
    });
    CAPTURE.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |event| {
            let Some((name, receipt)) = event.split_once(':') else {
                return false;
            };
            let Some((target, _)) = axis(name) else {
                return false;
            };
            let mut state = target.get();
            let Some(segment) = state.segment().cloned() else {
                return false;
            };
            let changed = match receipt {
                "active" => state.committed_start(&segment),
                "ready" => state.observe_artifact(&segment, CallCaptureResultStatus::Ready),
                "failed" => state.observe_artifact(&segment, CallCaptureResultStatus::Failed),
                _ => false,
            };
            if changed {
                target.revise(|value| *value = state);
            }
            changed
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
    controls: MediaControls,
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
    let mut barrier = garth::call_recovery::EpochBarrier::new(session.epoch_id);
    while controls.active_call.try_get().is_ok() {
        crate::runtime_helpers::sleep_for(Duration::from_millis(100)).await;
        if controls.active_call.try_get().is_err() {
            break;
        }
        let Some(cut) = CUT.with_borrow(Clone::clone) else {
            break;
        };
        if !prepare_sfu_epoch_change(
            &transport,
            &controls,
            &mut barrier,
            session.epoch_id,
            &cut,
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
        // The user requested both tracks, but the replacement grant permits
        // only audio. The camera must not resume or remain marked as active.
        next.desired_media.video = true;
        controls.camera_on.revise(|value| *value = true);
        if connect_recovered_sfu(
            &transport,
            &controls,
            &next,
            |_| {},
            || {
                (CUT.with_borrow(|slot| slot.as_ref() == Some(&cut))
                    && controls.active_call.try_get().is_ok())
                .then_some(arkret_sdk::CallInvitationMedia {
                    audio: true,
                    video: false,
                    screen: false,
                })
            },
        )
        .await?
        .is_some()
        {
            assert!(!controls.camera_on.get(), "revoked camera remained enabled");
            assert!(!controls.mic_muted.get(), "retained audio was muted");
            next.frame_key.zeroize();
            session = next;
            barrier.connected();
        }
    }
    Ok(())
}

fn session(options: &Options) -> JoinedMediaSession {
    let ScopeRef::Call {
        parent_scope,
        call_id,
    } = &options.group.effective_scope
    else {
        unreachable!()
    };
    let ScopeRef::Realm { realm_id } = parent_scope.as_ref() else {
        unreachable!()
    };
    let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    let now = arkret_canonical::Timestamp::now();
    JoinedMediaSession {
        backend_kind: "livekit".to_owned(),
        focus_handle: "fixture-focus".to_owned(),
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
        epoch_id: options.group.epoch,
    }
}
