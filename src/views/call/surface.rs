//! The retained call phase uses native Sapid controls and the original layout.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use garth::call_capture::{CapturePhase, CaptureState};
use glory::prelude::*;

use super::types::{CallParticipantView, CallStage};
use crate::presentation::{InksonContext, View, widgets};

type Callback = Rc<RefCell<Box<dyn FnMut()>>>;

#[derive(Default, Clone)]
pub(super) struct Callbacks(BTreeMap<&'static str, Callback>);
impl Callbacks {
    pub fn add(&mut self, key: &'static str, callback: impl FnMut() + 'static) {
        self.0
            .insert(key, Rc::new(RefCell::new(Box::new(callback))));
    }
    fn button(
        &self,
        key: &'static str,
        label: impl Into<Vary<String>>,
        enabled: impl Into<Vary<bool>>,
        destructive: bool,
    ) -> View {
        let callback = self.0.get(key).cloned();
        let class = if destructive {
            format!("btn danger btn-danger {key}")
        } else if matches!(
            key,
            "call-start-voice-button" | "call-accept-button" | "call-capture-confirm-button"
        ) {
            format!("primary {key}")
        } else {
            format!("btn secondary btn-secondary {key}")
        };
        Box::new(
            sapid::button()
                .unstyled()
                .class(class)
                .label(label)
                .enabled(enabled)
                .on_press(move || {
                    if let Some(callback) = &callback {
                        (callback.borrow_mut())();
                    }
                }),
        )
    }
    fn icon_control(
        &self,
        scope: &Scope,
        context: &Rc<InksonContext>,
        key: &'static str,
        appearance: Bond<(&'static str, &'static str, Option<bool>)>,
    ) -> View {
        let context = context.clone();
        let name = scope.bond(move || {
            context.locale.get();
            crate::i18n::tr(appearance.get().1)
        });
        let semantics = scope.bond(move || {
            Some(Box::new(glory::render::Semantics {
                pressed: appearance.get().2,
                ..Default::default()
            }))
        });
        let callback = self.0.get(key).cloned();
        Box::new(
            glory::ui::button()
                .class(format!("btn icon call-icon {key}"))
                .name(name)
                .semantics(semantics)
                .fill(widgets::reactive_distinct(appearance, |_, (icon, ..)| {
                    crate::components::icons::ui_icon_with_class(icon, "ui-icon call-control-icon")
                }))
                .on(glory::render::EventKind::Activate, move |_| {
                    if let Some(callback) = &callback {
                        (callback.borrow_mut())();
                    }
                }),
        )
    }
    fn toggle(
        &self,
        key: &'static str,
        label: impl Into<Vary<String>>,
        pressed: Cage<bool>,
    ) -> View {
        let callback = self.0.get(key).cloned();
        Box::new(
            sapid::toggle()
                .unstyled()
                .class(format!("btn secondary btn-secondary {key}"))
                .label(label)
                .pressed(pressed)
                .on_pressed_change(move |_| {
                    if let Some(callback) = &callback {
                        (callback.borrow_mut())();
                    }
                }),
        )
    }
}
#[derive(Clone, Copy)]
pub(super) struct CallSurface {
    pub chat_mode: Option<super::types::CallStartMode>,
    pub outgoing: bool,
    pub stage: Cage<CallStage>,
    pub status: Cage<String>,
    pub last_error: Cage<String>,
    pub mic_muted: Cage<bool>,
    pub camera_on: Cage<bool>,
    pub screen_sharing: Cage<bool>,
    pub recording: Cage<CaptureState>,
    pub transcription: Cage<CaptureState>,
    pub pending_capture: Cage<Option<String>>,
    pub participants: Cage<Vec<CallParticipantView>>,
    pub active_call_id: Cage<String>,
    pub active_realm: Cage<String>,
    pub peer_input: Cage<String>,
    pub group_input: Cage<String>,
    pub want_video_signal: Cage<bool>,
    pub media_plaintext_confirmed: Cage<bool>,
    pub can_confirm_leave: Bond<bool>,
    pub call_seq: Cage<u64>,
}
fn block(class: &str, children: Vec<View>) -> View {
    Box::new(view().class(class.to_owned()).fill(children))
}
fn label(class: &str, value: impl Into<Vary<String>>) -> View {
    Box::new(text().class(class.to_owned()).content(value))
}
fn field(
    scope: &Scope,
    key: &str,
    title: impl Into<Vary<String>>,
    value: Cage<String>,
    multiline: bool,
    state: CallSurface,
) -> View {
    let reset = key == "realm";
    let key = key.to_owned();
    let mut field = sapid::field(format!("call-{}-{key}", scope.id().slot()))
        .unstyled()
        .class(format!("form-row call-{key}-field"))
        .label(title);
    if key == "peer" {
        field = field.description(scope.bond(move || {
            if value.get().is_empty() {
                "Enter the complete account identity, including its Station.".to_owned()
            } else {
                String::new()
            }
        }));
    }
    Box::new(field.control(move |control| {
        sapid::text_field()
            .unstyled()
            .class(format!("input call-{key}-input"))
            .field(control)
            .value(value)
            .multiline(multiline)
            .on_value_change(move |next| {
                value.revise(|value| *value = next);
                if reset {
                    state
                        .media_plaintext_confirmed
                        .revise(|value| *value = false);
                }
            })
    }))
}
fn media_consent(_scope: &Scope, state: CallSurface, required: Bond<bool>) -> View {
    widgets::reactive_distinct(required, move |_, required| {
        if required {
            Box::new(
                sapid::checkbox()
                    .unstyled()
                    .class("checkbox-row call-media-plaintext-confirm")
                    .label("Media service can decrypt this call")
                    .checked(state.media_plaintext_confirmed)
                    .on_checked_change(move |next| {
                        state
                            .media_plaintext_confirmed
                            .revise(|value| *value = next)
                    }),
            )
        } else {
            widgets::empty()
        }
    })
}
pub(super) fn surface(
    scope: &Scope,
    context: Rc<InksonContext>,
    state: CallSurface,
    callbacks: Callbacks,
    decryption: Bond<bool>,
    actor: String,
    device: String,
) -> View {
    let account_context = context.clone();
    let account_label = scope.bond(move || {
        let _ = account_context.state_revision.get();
        account_context
            .state_store
            .read(|store| crate::views::helpers::actor_display_label(store, &actor))
    });
    let peer_account = scope.bond(move || {
        super::projection::one_to_one_target(&state.peer_input.get(), &state.group_input.get())
            .and_then(|peer| crate::mls_api_helpers::account_id_from_selector(&peer))
    });
    let profile_context = context.clone();
    let profile = widgets::resource(scope, move || {
        let realm = arkret_sdk::RealmId::new(state.active_realm.get()).ok();
        let actor = peer_account.get().map(arkret_sdk::ActorId::account);
        let base = profile_context.base_url.get();
        let token = profile_context.token.get();
        async move {
            if let (Some(realm), Some(actor)) = (realm, actor) {
                crate::identity::contact_profile::refresh(&base, token, realm, vec![actor])
                    .await
                    .map_err(|err| err.to_string())?;
            }
            Ok(())
        }
    });
    let target_context = context.clone();
    let target = scope.bond(move || {
        target_context.state_revision.get();
        target_context.locale.get();
        profile.data.get();
        let realm = state.active_realm.get();
        if let Some(account) = peer_account.get() {
            let name = target_context.state_store.read(|store| {
                super::projection::call_account_name(store, &realm, &account).or_else(|| {
                    state.chat_mode.is_some().then(|| {
                        crate::views::member_display::account_display_label(store, &account)
                    })
                })
            });
            if let Some(name) = name {
                return name;
            }
        }
        target_context
            .realm_tree_nodes
            .get()
            .iter()
            .find(|node| node.id == realm && node.kind == crate::models::RealmTreeNodeKind::Realm)
            .map(|node| node.title.clone())
            .filter(|title| {
                !title.trim().is_empty() && title != &realm && !title.starts_with("ak:")
            })
            .unwrap_or_else(|| {
                crate::i18n::tr(
                    if state.peer_input.get().is_empty() && state.group_input.get().is_empty() {
                        "call.choose_target"
                    } else {
                        "call.control.participant"
                    },
                )
            })
    });
    let device_label = crate::views::helpers::short_protocol_id(&device);
    let phase_label = scope.bond({
        let context = context.clone();
        move || {
            context.locale.get();
            crate::i18n::tr(match state.stage.get() {
                CallStage::Idle if state.chat_mode.is_some() => "call.confirm",
                CallStage::Idle => "call.phase.prepare",
                CallStage::OutgoingRinging => "call.phase.outgoing",
                CallStage::IncomingRinging => "call.phase.incoming",
                CallStage::Connecting => "call.phase.connecting",
                CallStage::Active => "call.phase.active",
                CallStage::Ended => "call.phase.ended",
            })
        }
    });
    let header = block(
        "event-head call-heading",
        vec![
            label(
                "call-heading-label",
                context.translated(scope, "call.heading"),
            ),
            label("badge call-stage", phase_label),
        ],
    );
    let identity = block(
        "event-head",
        vec![
            label(
                "mono call-active-id",
                scope.bond(move || {
                    let id = state.active_call_id.get();
                    if id.is_empty() {
                        "no active call".into()
                    } else {
                        id
                    }
                }),
            ),
            label("mono", account_label),
            label("mono", device_label),
        ],
    );
    let mut identity = Some(identity);
    let identity: View = Box::new(
        sapid::collapsible(format!("call-details-{}", scope.id().slot()))
            .unstyled()
            .class("call-technical-details")
            .label(context.translated(scope, "call.technical_details"))
            .default_open(false)
            .content_policy(sapid::ContentPolicy::KeepMounted)
            .content(move || identity.take().unwrap_or_else(widgets::empty)),
    );
    let call_target = block("call-target", vec![label("call-target-name", target)]);
    let phase_context = context.clone();
    let phase_callbacks = callbacks.clone();
    let phase = widgets::reactive_distinct(state.stage, move |scope, phase| {
        let context = phase_context.clone();
        let callbacks = phase_callbacks.clone();
        match phase {
            CallStage::Idle if state.chat_mode.is_some() => {
                let key = if state.chat_mode == Some(super::types::CallStartMode::P2p) {
                    "call-start-voice-button"
                } else {
                    "call-start-group-button"
                };
                block(
                    "event call-confirm",
                    vec![
                        media_consent(scope, state, decryption),
                        callbacks.button(
                            key,
                            context.translated(scope, "call.confirm"),
                            scope.bond(move || {
                                !decryption.get() || state.media_plaintext_confirmed.get()
                            }),
                            false,
                        ),
                    ],
                )
            }
            CallStage::Idle => {
                let can_voice = scope.bond(move || {
                    !state.active_realm.get().trim().is_empty()
                        && super::projection::one_to_one_target(
                            &state.peer_input.get(),
                            &state.group_input.get(),
                        )
                        .is_some()
                        && (!decryption.get() || state.media_plaintext_confirmed.get())
                });
                let can_group = scope.bond(move || {
                    arkret_sdk::RealmId::new(state.active_realm.get()).is_ok()
                        && !super::projection::participant_list_from_input(&state.group_input.get())
                            .is_empty()
                        && (!decryption.get() || state.media_plaintext_confirmed.get())
                });
                let mut technical = Some(block(
                    "call-manual-fields",
                    vec![
                        field(scope, "realm", "Realm", state.active_realm, false, state),
                        field(scope, "peer", "Peer (1:1)", state.peer_input, false, state),
                        field(
                            scope,
                            "group",
                            "Group participants (SFU)",
                            state.group_input,
                            true,
                            state,
                        ),
                    ],
                ));
                let manual: View = Box::new(
                    sapid::collapsible(format!("call-manual-{}", scope.id().slot()))
                        .unstyled()
                        .class("call-manual-targets")
                        .label(context.translated(scope, "call.manual_targets"))
                        .default_open(state.active_realm.get_untracked().is_empty())
                        .content_policy(sapid::ContentPolicy::KeepMounted)
                        .content(move || technical.take().unwrap_or_else(widgets::empty)),
                );
                let targets = call_targets(scope, context.clone(), state);
                block(
                    "event call-dialer",
                    vec![
                        targets,
                        manual,
                        media_consent(scope, state, decryption),
                        block(
                            "actions",
                            vec![
                                callbacks.toggle(
                                    "call-want-video-toggle",
                                    scope.bond(move || {
                                        if state.want_video_signal.get() {
                                            "Video: on"
                                        } else {
                                            "Video: off"
                                        }
                                        .to_owned()
                                    }),
                                    state.want_video_signal,
                                ),
                                callbacks.button(
                                    "call-start-voice-button",
                                    context.translated(scope, "call.start_direct"),
                                    can_voice,
                                    false,
                                ),
                                callbacks.button(
                                    "call-start-group-button",
                                    context.translated(scope, "call.start_group"),
                                    can_group,
                                    false,
                                ),
                            ],
                        ),
                    ],
                )
            }
            CallStage::OutgoingRinging => block(
                "event call-outgoing-banner",
                vec![
                    label(
                        "event-head",
                        context.translated(
                            scope,
                            if state.want_video_signal.get_untracked() {
                                "call.video_label"
                            } else {
                                "call.voice_label"
                            },
                        ),
                    ),
                    callbacks.button(
                        "call-cancel-button",
                        context.translated(scope, "common.cancel"),
                        true,
                        true,
                    ),
                ],
            ),
            CallStage::IncomingRinging => block(
                "event call-incoming-banner",
                vec![
                    label("event-head", "Incoming call"),
                    media_consent(scope, state, decryption),
                    block(
                        "actions",
                        vec![
                            callbacks.button(
                                "call-accept-button",
                                "Accept",
                                scope.bond(move || {
                                    !decryption.get() || state.media_plaintext_confirmed.get()
                                }),
                                false,
                            ),
                            callbacks.button("call-decline-button", "Decline", true, true),
                        ],
                    ),
                ],
            ),
            CallStage::Connecting => block(
                "event call-connecting-panel",
                vec![
                    label(
                        "event-head",
                        context.translated(scope, "call.phase.connecting"),
                    ),
                    if state.outgoing {
                        callbacks.button(
                            "call-cancel-button",
                            context.translated(scope, "common.cancel"),
                            true,
                            true,
                        )
                    } else {
                        widgets::empty()
                    },
                ],
            ),
            CallStage::Active => {
                let grid = widgets::reactive(state.participants, |_, participants| {
                    let mut actor_counts = std::collections::BTreeMap::<String, usize>::new();
                    for p in &participants {
                        *actor_counts.entry(p.actor_id.clone()).or_default() += 1;
                    }
                    block(
                        "call-grid",
                        participants
                            .into_iter()
                            .map(|p| {
                                let mut badges = vec![];
                                if actor_counts.get(&p.actor_id).copied().unwrap_or(0) > 1
                                    && let Some(device_id) = p.device_id.as_deref()
                                {
                                    badges.push(label(
                                        "badge mono call-tile-device",
                                        crate::views::helpers::short_protocol_id(device_id),
                                    ));
                                }
                                if p.muted {
                                    badges.push(label("badge", "muted"));
                                }
                                if p.speaking {
                                    badges.push(label("badge badge-success", "speaking"));
                                }
                                if p.screen_sharing {
                                    badges.push(label("badge badge-info", "screen"));
                                }
                                block(
                                    if p.speaking {
                                        "call-tile speaking"
                                    } else {
                                        "call-tile"
                                    },
                                    vec![
                                        label("call-tile-name mono", p.display_name),
                                        block("call-tile-badges", badges),
                                    ],
                                )
                            })
                            .collect(),
                    )
                });
                let capture_callbacks = callbacks.clone();
                let capture = widgets::reactive_distinct(state.pending_capture, move |_, kind| {
                    if let Some(kind) = kind {
                        block(
                            "event call-capture-confirmation",
                            vec![
                                label(
                                    "event-head",
                                    if kind == "recording" {
                                        "Confirm recording"
                                    } else {
                                        "Confirm transcription"
                                    },
                                ),
                                label("badge danger", "capture"),
                                block(
                                    "actions",
                                    vec![
                                        capture_callbacks.button(
                                            "call-capture-confirm-button",
                                            "Confirm",
                                            true,
                                            false,
                                        ),
                                        capture_callbacks.button(
                                            "call-capture-cancel-button",
                                            "Cancel",
                                            true,
                                            false,
                                        ),
                                    ],
                                ),
                            ],
                        )
                    } else {
                        widgets::empty()
                    }
                });
                let mut moderation = Some(super::moderator::moderator_controls(
                    scope,
                    context.clone(),
                    state.active_realm,
                    state.active_call_id,
                    state.participants,
                    state.call_seq,
                ));
                let moderator: View = Box::new(
                    sapid::collapsible(format!("call-moderation-{}", scope.id().slot()))
                        .unstyled()
                        .class("call-moderation")
                        .label(context.translated(scope, "call.moderation"))
                        .default_open(false)
                        .content(move || moderation.take().unwrap_or_else(widgets::empty)),
                );
                block(
                    "call-active-panel",
                    vec![
                        widgets::reactive_distinct(state.recording, |_, recording| match recording
                            .phase()
                        {
                            CapturePhase::Off => widgets::empty(),
                            CapturePhase::Pending => label(
                                "badge call-recording-status",
                                crate::i18n::tr("call.recording_pending"),
                            ),
                            CapturePhase::Active => block(
                                "call-capture-notice call-recording-notice",
                                vec![label(
                                    "badge call-recording-status",
                                    crate::i18n::tr("call.recording_active"),
                                )],
                            ),
                            CapturePhase::Stopped => label(
                                "badge call-recording-status call-recording-finalizing",
                                crate::i18n::tr("call.recording_stopped"),
                            ),
                            CapturePhase::Ready => label(
                                "badge call-recording-status call-recording-ready",
                                crate::i18n::tr("call.recording_ready"),
                            ),
                            CapturePhase::Failed => label(
                                "badge call-recording-status call-recording-failed",
                                crate::i18n::tr("call.recording_failed"),
                            ),
                        }),
                        widgets::reactive_distinct(state.transcription, |_, transcription| {
                            match transcription.phase() {
                                CapturePhase::Off => widgets::empty(),
                                CapturePhase::Pending => label(
                                    "badge call-transcription-status",
                                    crate::i18n::tr("call.transcription_pending"),
                                ),
                                CapturePhase::Active => block(
                                    "call-capture-notice call-transcription-notice",
                                    vec![label(
                                        "badge call-transcription-status",
                                        crate::i18n::tr("call.transcription_active"),
                                    )],
                                ),
                                CapturePhase::Stopped => label(
                                    "badge call-transcription-status call-transcription-finalizing",
                                    crate::i18n::tr("call.transcription_stopped"),
                                ),
                                CapturePhase::Ready | CapturePhase::Failed => label(
                                    &format!(
                                        "badge call-transcription-status call-transcription-{}",
                                        if transcription.phase() == CapturePhase::Ready {
                                            "ready"
                                        } else {
                                            "failed"
                                        }
                                    ),
                                    crate::i18n::tr(
                                        if transcription.phase() == CapturePhase::Ready {
                                            "call.transcription_ready"
                                        } else {
                                            "call.transcription_failed"
                                        },
                                    ),
                                ),
                            }
                        }),
                        grid,
                        block(
                            "actions call-controls",
                            vec![
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-mute-button",
                                    scope.bond(move || {
                                        if state.mic_muted.get() {
                                            ("mic-off", "call.control.unmute", Some(true))
                                        } else {
                                            ("mic", "call.control.mute", Some(false))
                                        }
                                    }),
                                ),
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-camera-button",
                                    scope.bond(move || {
                                        if state.camera_on.get() {
                                            ("video", "call.control.camera_off", Some(true))
                                        } else {
                                            ("video-off", "call.control.camera_on", Some(false))
                                        }
                                    }),
                                ),
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-screen-share-button",
                                    scope.bond(move || {
                                        if state.screen_sharing.get() {
                                            (
                                                "screen-share",
                                                "call.control.stop_sharing",
                                                Some(true),
                                            )
                                        } else {
                                            (
                                                "screen-share",
                                                "call.control.share_screen",
                                                Some(false),
                                            )
                                        }
                                    }),
                                ),
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-record-button",
                                    scope.bond(move || {
                                        if state.recording.get().is_active_capture() {
                                            ("record", "call.control.stop_recording", Some(true))
                                        } else {
                                            ("record", "call.control.record", Some(false))
                                        }
                                    }),
                                ),
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-transcribe-button",
                                    scope.bond(move || {
                                        if state.transcription.get().is_active_capture() {
                                            (
                                                "captions",
                                                "call.control.stop_transcribing",
                                                Some(true),
                                            )
                                        } else {
                                            ("captions", "call.control.transcribe", Some(false))
                                        }
                                    }),
                                ),
                                callbacks.icon_control(
                                    scope,
                                    &context,
                                    "call-leave-button",
                                    scope.bond(|| ("phone-down", "call.control.leave", None)),
                                ),
                            ],
                        ),
                        capture,
                        moderator,
                    ],
                )
            }
            CallStage::Ended => block(
                "event call-ended-panel",
                vec![
                    widgets::reactive_distinct(state.can_confirm_leave, {
                        let callbacks = callbacks.clone();
                        let context = context.clone();
                        move |scope, confirmed_leg| {
                            if confirmed_leg {
                                callbacks.button(
                                    "call-leave-button",
                                    context.translated(scope, "call.control.leave"),
                                    true,
                                    false,
                                )
                            } else {
                                widgets::empty()
                            }
                        }
                    }),
                    if state.chat_mode.is_some() {
                        callbacks.button(
                            "call-back-to-chat",
                            context.translated(scope, "call.back_to_chat"),
                            true,
                            false,
                        )
                    } else {
                        callbacks.button("call-reset-button", "New call", true, false)
                    },
                ],
            ),
        }
    });
    let status = widgets::reactive(state.status, |_, value| {
        if value.is_empty() || value == "connected" {
            widgets::empty()
        } else {
            Box::new(
                view()
                    .role(Role::Status)
                    .class("muted call-status")
                    .fill(widgets::plain(value)),
            )
        }
    });
    let error = widgets::reactive(state.last_error, |_, value| {
        if value.is_empty() {
            widgets::empty()
        } else {
            Box::new(
                view()
                    .role(Role::Alert)
                    .class("muted error call-error")
                    .fill(widgets::plain(value)),
            )
        }
    });
    block(
        "timeline call-panel",
        vec![block(
            "event",
            vec![
                header,
                call_target,
                block("call-remote-media", vec![]),
                phase,
                status,
                error,
                identity,
            ],
        )],
    )
}

fn call_targets(scope: &Scope, context: Rc<InksonContext>, state: CallSurface) -> View {
    let source_context = context.clone();
    let source = scope.bond(move || {
        let _ = source_context.state_revision.get();
        let realm = state.active_realm.get();
        let own = source_context
            .active_account
            .get()
            .map(|account| account.authority);
        source_context
            .state_store
            .read(|store| super::projection::call_member_choices(store, &realm, own.as_ref()))
    });
    widgets::reactive_distinct(source, move |scope, choices_for_realm| {
        let mut choices = Vec::new();
        for (peer, name) in choices_for_realm {
            let selected = peer.clone();
            choices.push(Box::new(
                sapid::checkbox()
                    .unstyled()
                    .class("checkbox-row call-target-choice")
                    .label(name)
                    .checked(scope.bond(move || {
                        super::projection::participant_list_from_input(&state.group_input.get())
                            .contains(&selected)
                    }))
                    .on_checked_change(move |checked| {
                        let mut peers = super::projection::participant_list_from_input(
                            &state.group_input.get_untracked(),
                        );
                        peers.retain(|value| value != &peer);
                        if checked {
                            peers.push(peer.clone());
                        }
                        state.group_input.revise(|value| *value = peers.join("\n"));
                    }),
            ) as View);
        }
        if choices.is_empty() {
            return label(
                "muted call-target-hint",
                context.translated(scope, "call.context_hint"),
            );
        }
        let mut choices = Some(block("call-target-choices", choices));
        Box::new(
            sapid::collapsible(format!("call-members-{}", scope.id().slot()))
                .unstyled()
                .class("call-member-picker")
                .label(context.translated(scope, "call.choose_members"))
                .default_open(state.peer_input.get_untracked().is_empty())
                .content_policy(sapid::ContentPolicy::KeepMounted)
                .content(move || choices.take().unwrap_or_else(widgets::empty)),
        )
    })
}
