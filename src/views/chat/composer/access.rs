//! Explicit private protection and per-admission controls. The displayed
//! audience and edit buffer are scoped to one owner, project and source.
use arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload;

pub(super) mod restrictions;
use super::super::native::button;
use super::*;
use crate::presentation::widgets::{empty, line, plain, reactive_distinct};
use crate::sidecar::PersonalSidecarEnrollment;

#[derive(Clone, Copy, PartialEq)]
enum Permission {
    Reply,
    Call,
    Audio,
    Video,
    Screen,
    Recording,
    Transcript,
}

impl Permission {
    fn value(self, p: &SidecarPermissionSetPayload) -> bool {
        match self {
            Self::Reply => p.reply_allowed,
            Self::Call => p.call_initiate_allowed,
            Self::Audio => p.allowed_call_media.audio,
            Self::Video => p.allowed_call_media.video,
            Self::Screen => p.allowed_call_media.screen,
            Self::Recording => p.recording_allowed,
            Self::Transcript => p.transcription_allowed,
        }
    }
    fn toggle(self, p: &mut SidecarPermissionSetPayload) {
        let enabled = !self.value(p);
        match self {
            Self::Reply => p.reply_allowed = enabled,
            Self::Call => {
                p.call_initiate_allowed = enabled;
                if !enabled {
                    p.allowed_call_media.audio = false;
                    p.allowed_call_media.video = false;
                    p.allowed_call_media.screen = false;
                }
            }
            Self::Audio => p.allowed_call_media.audio = enabled,
            Self::Video => p.allowed_call_media.video = enabled,
            Self::Screen => p.allowed_call_media.screen = enabled,
            Self::Recording => p.recording_allowed = enabled,
            Self::Transcript => p.transcription_allowed = enabled,
        }
    }
}

fn review(
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    upgrade: bool,
) {
    let current = context.get_untracked();
    let Some(session) = current.active_sidecar_session else {
        return;
    };
    let strand = controller.selected_channel.get_untracked();
    let owner = current.authority;
    let project = current.selected_realm_id;
    if session.controller_account_id != owner || !session.matches_route(&project, &strand) {
        return;
    }
    let base = app.base_url.get_untracked();
    let token = current.token.get_untracked();
    let Ok(fence) = crate::transport::auth::AuthoringSessionFence::capture() else {
        return;
    };
    let device = current.device_id;
    super::super::task::dispatch(async move {
        let result = async {
            let api = crate::transport::auth::authed_api_ready(&base, token).await?;
            let http = api.sdk_http_client()?;
            let mut view = http.sidecar_get(&session.sidecar_id).await?;
            view.validate()?;
            fence.check()?;
            anyhow::ensure!(
                view.sidecar.controller_account_id == owner
                    && view.sidecar.id == session.sidecar_id
                    && view.sidecar.source_realm_id.as_str() == project,
                "Private stream changed"
            );
            if upgrade || (view.mls_context.is_none() && !crate::sidecar::is_plaintext(&view)) {
                if upgrade {
                    anyhow::ensure!(
                        crate::sidecar::is_plaintext(&view)
                            && session.reviewed_audience.as_ref()
                                == Some(&view.participant_authority),
                        "Review the current audience before upgrading"
                    );
                }
                view = crate::mls::sidecar_bootstrap::activate_private_group(
                    &api,
                    &app.state_store.handle(),
                    &owner,
                    &device,
                    &view,
                )
                .await?;
            }
            crate::realm_events_engine::refresh_sidecar_history(
                &http,
                &owner,
                crate::identity::device_directory::session_cache_epoch(),
                &session.sidecar_id,
                app.state_store.handle(),
                || fence.check().is_ok(),
            )
            .await?;
            fence.check()?;
            let agents = view
                .participant_authority
                .desired_agents
                .iter()
                .map(|agent| agent.agent_account_id.clone())
                .collect();
            let mut buffer = app
                .state_store
                .read(|s| PersonalSidecarEnrollment::review(&view, agents, strand.clone(), s))?;
            buffer.restrictions = restrictions::observations(&http, &view)
                .await
                .unwrap_or_default();
            Ok::<_, anyhow::Error>(buffer)
        }
        .await;
        if fence.check().is_err()
            || controller.selected_channel.get_untracked() != strand
            || context.get_untracked().selected_realm_id != project
        {
            return;
        }
        match result {
            Ok(review) => controller.sidecar_enrollment.revise(|p| *p = Some(review)),
            Err(error) => controller.status_msg.revise(|s| *s = error.to_string()),
        };
    });
}

fn readers(
    scope: &Scope,
    app: &crate::presentation::InksonContext,
    endpoints: &[arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint],
    audience: Option<&arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage>,
) -> View {
    let current = endpoints
        .iter()
        .map(|endpoint| endpoint.agent_account_id.to_string())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let text = if current.is_empty() {
        app.translated(scope, "chat.sidecar.no_readers")
    } else {
        app.translated_args(scope, "chat.sidecar.readers", move || {
            vec![("readers", current.clone())]
        })
    };
    let effective = crate::presentation::widgets::paragraph("sidecar-actual-readers", text);
    let pending = audience
        .into_iter()
        .flat_map(|targets| targets.desired_agents.iter())
        .filter(|agent| {
            !endpoints.iter().any(|endpoint| {
                endpoint.agent_account_id == agent.agent_account_id
                    && endpoint.admission_generation == agent.admission_generation
            })
        })
        .map(|agent| agent.agent_account_id.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if pending.is_empty() {
        return effective;
    }
    let status = app.translated_args(scope, "chat.sidecar.pending_readers", move || {
        vec![("readers", pending.clone())]
    });
    line(
        "sidecar-readers",
        vec![
            effective,
            crate::presentation::widgets::paragraph("sidecar-pending-readers", status),
        ],
    )
}

pub(super) fn controls(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    preview: Bond<Preview>,
) -> View {
    reactive_distinct(
        scope.bond(move || {
            let current = context.get();
            let source = (
                current.authority,
                current.selected_realm_id,
                controller.selected_channel.get(),
            );
            let selected = controller.sidecar_plaintext.get().as_ref() == Some(&source);
            let private = preview.get().route == arkret_sdk::AgentMentionRoute::Sidecar;
            (
                source,
                selected,
                private,
                current.active_sidecar_session,
                current.selected_channel_security_encrypted,
                controller.sidecar_enrollment.get().is_some(),
            )
        }),
        move |scope, (source, selected, private, session, encrypted, editing)| {
            if editing {
                return empty();
            }
            if let Some(host) = session {
                let client = app.clone();
                let mut buttons = vec![button(
                    app.translated(scope, "chat.sidecar.access"),
                    "secondary sidecar-review",
                    true,
                    move || review(client.clone(), controller, context, false),
                )];
                if private {
                    buttons.push(readers(
                        scope,
                        &app,
                        &host.effective_endpoints,
                        host.reviewed_audience.as_ref(),
                    ));
                }
                if host.plaintext_ready {
                    let client = app.clone();
                    buttons.push(button(
                        app.translated(scope, "chat.sidecar.upgrade"),
                        "secondary sidecar-upgrade",
                        true,
                        move || review(client.clone(), controller, context, true),
                    ));
                }
                return line("composer-tools", buttons);
            }
            if !private || encrypted {
                return empty();
            }
            let label = if selected {
                "chat.sidecar.undo_plaintext"
            } else {
                "chat.sidecar.choose_plaintext"
            };
            button(
                app.translated(scope, label),
                "secondary sidecar-plaintext-choice",
                true,
                move || {
                    controller
                        .sidecar_plaintext
                        .revise(|entry| *entry = (!selected).then(|| source.clone()));
                },
            )
        },
    )
}

pub(super) fn restriction_label(reason: crate::sidecar::PrivateRestriction) -> &'static str {
    use crate::sidecar::PrivateRestriction as R;
    match reason {
        R::Paused => "chat.sidecar.agent_paused",
        R::Deactivated => "chat.sidecar.agent_deactivated",
        R::RuntimeKeyMissing => "chat.sidecar.agent_key",
        R::ReadRestricted => "chat.sidecar.agent_read",
        R::DeliveryRestricted => "chat.sidecar.agent_delivery",
        R::Unverified => "chat.sidecar.reason_unverified",
    }
}

pub(super) fn editor(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    pending: &PersonalSidecarEnrollment,
) -> Vec<View> {
    let mut groups = vec![readers(
        scope,
        &app,
        &pending.effective_endpoints,
        Some(&pending.audience.participant_authority),
    )];
    for (agent, reason) in &pending.restrictions {
        let key = restriction_label(*reason);
        let subject = agent.to_string();
        groups.push(crate::presentation::widgets::paragraph(
            "sidecar-project-restriction",
            app.translated_args(scope, key, move || vec![("agent", subject.clone())]),
        ));
    }
    for (index, grant) in pending.permissions.iter().enumerate() {
        let mut row = vec![plain(format!(
            "{} (#{})",
            grant.agent_account_id, grant.admission_generation
        ))];
        for (permission, key) in [
            (Permission::Reply, "chat.sidecar.reply"),
            (Permission::Call, "chat.sidecar.call"),
            (Permission::Audio, "chat.sidecar.audio"),
            (Permission::Video, "chat.sidecar.video"),
            (Permission::Screen, "chat.sidecar.screen"),
            (Permission::Recording, "chat.sidecar.recording"),
            (Permission::Transcript, "chat.sidecar.transcript"),
        ] {
            let allowed = grant.call_initiate_allowed
                || !matches!(
                    permission,
                    Permission::Audio | Permission::Video | Permission::Screen
                );
            let enabled = permission.value(grant);
            let expected = grant.clone();
            let sidecar = pending.sidecar.clone();
            let label = app.translated(scope, key);
            row.push(button(
                scope.bond(move || format!("{} {}", if enabled { "✓" } else { "○" }, label.get())),
                "secondary sidecar-permission",
                allowed,
                move || {
                    controller.sidecar_enrollment.revise(|current| {
                        if let Some(current) = current
                            && current.sidecar == sidecar
                            && current.permissions.get(index) == Some(&expected)
                        {
                            permission.toggle(&mut current.permissions[index]);
                        }
                    });
                },
            ));
        }
        groups.push(line("composer-tools sidecar-permissions", row));
    }
    groups.push(button(
        app.translated(scope, "chat.sidecar.cancel"),
        "secondary sidecar-dismiss",
        true,
        move || {
            controller.sidecar_enrollment.revise(|value| *value = None);
        },
    ));
    groups
}

#[test]
fn owner_can_save_media_permissions_independently_of_reply_and_capture() {
    let mut permission = SidecarPermissionSetPayload {
        agent_account_id: crate::test_support::authority("did:web:assistant.example"),
        agent_join_event_id: arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [75; 32],
        ),
        controller_join_event_id: arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [76; 32],
        ),
        admission_generation: 9,
        expected_commit_id: None,
        reply_allowed: false,
        call_initiate_allowed: false,
        allowed_call_media: arkret_models_collaboration::call_invitation::CallInvitationMedia {
            audio: false,
            video: false,
            screen: false,
        },
        recording_allowed: false,
        transcription_allowed: false,
    };
    for p in [
        Permission::Call,
        Permission::Audio,
        Permission::Video,
        Permission::Screen,
        Permission::Reply,
        Permission::Transcript,
        Permission::Recording,
    ] {
        p.toggle(&mut permission);
        assert!(p.value(&permission));
    }
    permission.validate().unwrap();
    Permission::Call.toggle(&mut permission);
    permission.validate().unwrap();
    assert!(
        permission.reply_allowed
            && permission.recording_allowed
            && permission.transcription_allowed
    );
    assert!(
        !permission.allowed_call_media.audio
            && !permission.allowed_call_media.video
            && !permission.allowed_call_media.screen
    );
    assert_eq!(permission.admission_generation, 9);
}
