//! Adding a sibling is independent of the Agent access editor.
use super::*;
use crate::mls::sidecar_bootstrap::device::{Device, Review, Session};
use crate::sidecar::HostedSidecarState;

#[derive(Clone, Default, PartialEq)]
enum Step {
    #[default]
    Closed,
    Select(Vec<Device>),
    Confirm(Box<Review>),
}
enum Action {
    Load,
    Select(Device),
    Confirm(Box<Review>),
}

// This key only keeps the disabled confirmation panel mounted. Readiness
// for signing always comes from the live session and the verified store.
pub(super) fn panel_session(
    current: Option<HostedSidecarState>,
    confirming: Option<&HostedSidecarState>,
) -> Option<HostedSidecarState> {
    if let (Some(live), Some(reviewed)) = (&current, confirming)
        && reviewed.membership_ready()
        && !live.native_mls_ready
    {
        let mut waiting = reviewed.clone();
        waiting.native_mls_ready = false;
        if live == &waiting {
            return Some(reviewed.clone());
        }
    }
    current
}

pub(super) fn panel(
    scope: &Scope,
    ctx: Rc<InksonContext>,
    session: HostedSidecarState,
    busy: Cage<bool>,
    completed: Cage<Option<String>>,
    confirming: Cage<Option<HostedSidecarState>>,
) -> View {
    let generation = ctx.session_generation.get_untracked();
    let active = ctx.active_account.get_untracked();
    let Some(account) = active
        .as_ref()
        .filter(|a| a.authority == session.controller_account_id && session.membership_ready())
        .cloned()
    else {
        return empty();
    };
    let owner = scope.downgrade();
    let step = scope.cage(Step::Closed);
    let status = scope.cage(String::new());
    let sidecar = session.sidecar_id.clone();
    let trace = session.trace_id.clone();
    let run = Rc::new(move |action: Action| {
        let Some(owner) = owner.upgrade() else { return };
        if busy.get_untracked()
            || !ctx.session_matches(generation, &active)
            || ctx.hosted_sidecar.get_untracked().as_ref() != Some(&session)
        {
            return;
        }
        let ctx = ctx.clone();
        let session = session.clone();
        let active = active.clone();
        let account = account.clone();
        let confirmed = matches!(&action, Action::Confirm(_));
        busy.revise(|v| *v = true);
        if confirmed {
            confirming.revise(|slot| *slot = Some(session.clone()));
        }
        completed.revise(|v| *v = None);
        status.revise(|v| *v = ctx.tr("sidecar.devices.checking"));
        let writer = ctx.clone();
        let task = async move {
            let current = || {
                busy.is_alive()
                    && ctx.session_matches(generation, &active)
                    && panel_session(
                        ctx.hosted_sidecar.get_untracked(),
                        confirmed.then_some(&session),
                    )
                    .as_ref()
                        == Some(&session)
            };
            let live =
                || current() && ctx.hosted_sidecar.get_untracked().as_ref() == Some(&session);
            let result = async {
                anyhow::ensure!(current(), "Sidecar session changed");
                let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
                let api = crate::transport::auth::authed_api_ready(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                )
                .await?;
                let state = ctx.state_store.handle();
                let admission = Session {
                    api: &api,
                    state: &state,
                    owner: &account.authority,
                    requester: &account.device_id,
                    sidecar: &session.sidecar_id,
                    source: &session.source_realm_id,
                    active: &current,
                    live: &live,
                    fence: &fence,
                };
                match action {
                    Action::Load => {
                        Ok::<_, anyhow::Error>((Step::Select(admission.choices().await?), None))
                    }
                    Action::Select(device) => Ok((
                        Step::Confirm(Box::new(admission.review(&device).await?)),
                        None,
                    )),
                    Action::Confirm(review) => {
                        Ok((Step::Closed, Some(admission.confirm(&review).await?)))
                    }
                }
            }
            .await;
            if !busy.is_alive() {
                return;
            }
            if confirmed {
                confirming.revise(|slot| *slot = None);
            }
            busy.revise(|v| *v = false);
            if !current() {
                return;
            }
            match result {
                Ok((next, installed)) => {
                    step.revise(|v| *v = next);
                    status.revise(String::clear);
                    if let Some(view) = installed {
                        completed.revise(|v| *v = Some(session.trace_id.clone()));
                        ctx.hosted_sidecar.revise(|open| {
                            if let Some(open) =
                                open.as_mut().filter(|s| s.trace_id == session.trace_id)
                            {
                                open.native_mls_ready = ctx
                                    .state_store
                                    .read(|s| crate::sidecar::native_mls_ready_for_view(s, &view));
                                open.access_readiness = view.access_readiness;
                                open.mls_context = Some(view.mls_context);
                                open.effective_endpoints = view.effective_endpoints;
                            }
                        });
                    }
                }
                Err(error) => {
                    step.revise(|v| *v = Step::Closed);
                    tracing::warn!(%error,"Sidecar device review stopped");
                    status.revise(|v| *v = ctx.tr("sidecar.devices.stopped"));
                }
            }
        };
        if confirmed {
            // Installing the Add can advance the live epoch and retire this
            // panel before the replay receipt arrives. Keep the frozen write
            // in the originating session. The review still gates authoring,
            // and a retired panel must never receive the result.
            writer.spawn_session_write(task);
        } else if let Err(error) = owner.spawn(task) {
            busy.revise(|v| *v = false);
            owner.report_error(error);
        }
    });
    let controls = reactive_distinct(step, move |scope, state| {
        let enabled = scope.bond(move || !busy.get());
        let tr = crate::i18n::tr;
        let mut rows = Vec::<View>::new();
        match state {
            Step::Closed => {
                let run = run.clone();
                return native::button(
                    tr("sidecar.devices.open"),
                    "btn btn-secondary sidecar-devices-open",
                    enabled,
                    move || run(Action::Load),
                );
            }
            Step::Select(devices) => {
                rows.push(paragraph(
                    "muted",
                    tr(if devices.is_empty() {
                        "sidecar.devices.none"
                    } else {
                        "sidecar.devices.choose"
                    }),
                ));
                for d in devices {
                    rows.push(paragraph("sidecar-device-id", d.id.to_string()));
                    let run = run.clone();
                    rows.push(native::button(
                        tr("sidecar.devices.review"),
                        "btn btn-secondary sidecar-device-review",
                        enabled,
                        move || run(Action::Select(d.clone())),
                    ));
                }
            }
            Step::Confirm(review) => {
                rows.push(paragraph(
                    "sidecar-device-scope",
                    format!("Sidecar {sidecar}"),
                ));
                rows.push(paragraph("muted", tr("sidecar.devices.owners")));
                for d in &review.owners {
                    rows.push(paragraph(
                        "sidecar-device-reader",
                        format!("{}\n{}", d.id, d.authorization),
                    ));
                }
                rows.push(paragraph("muted", tr("sidecar.devices.selected")));
                if review.selected.is_empty() {
                    rows.push(paragraph("muted", tr("sidecar.devices.no_agents")));
                }
                for agent in &review.selected {
                    rows.push(paragraph(
                        "sidecar-device-agent",
                        agent.agent_account_id.to_string(),
                    ));
                }
                rows.push(paragraph("muted", tr("sidecar.devices.effective")));
                if review.effective.is_empty() {
                    rows.push(paragraph("muted", tr("sidecar.devices.no_agents")));
                }
                for agent in &review.effective {
                    if let arkret_wire::EndpointId::AgentRuntime {
                        verification_method,
                    } = &agent.endpoint
                    {
                        rows.push(paragraph(
                            "sidecar-device-runtime",
                            format!(
                                "{}\n{}\n{}",
                                agent.agent_account_id,
                                verification_method,
                                agent.authorization_event_ref
                            ),
                        ));
                    }
                }
                let a = &review.allocation;
                rows.push(paragraph("muted", tr("sidecar.devices.target")));
                rows.push(paragraph(
                    "sidecar-device-target",
                    format!(
                        "{}\n{}\n{} {}\nEpoch {}\n{}\n{}",
                        review.target.id,
                        review.target.authorization,
                        tr("sidecar.devices.generation"),
                        a.device_generation,
                        a.epoch,
                        a.base_group_state_event_id,
                        a.permission_commit_id
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_default()
                    ),
                ));
                rows.push(paragraph("muted", tr("sidecar.devices.warning")));
                let run = run.clone();
                rows.push(native::button(
                    tr("sidecar.devices.confirm"),
                    "btn btn-primary sidecar-device-confirm",
                    enabled,
                    move || run(Action::Confirm(review.clone())),
                ));
            }
        }
        rows.push(native::button(
            tr("sidecar.devices.cancel"),
            "btn btn-secondary sidecar-device-cancel",
            enabled,
            move || step.revise(|v| *v = Step::Closed),
        ));
        Box::new(view().class("sidecar-device-access").fill(rows))
    });
    Box::new(view().fill((
        controls,
        paragraph("muted sidecar-device-status", status),
        reactive_distinct(completed, move |_, done| {
            if done.as_ref() == Some(&trace) {
                paragraph(
                    "muted sidecar-device-sent",
                    crate::i18n::tr("sidecar.devices.sent"),
                )
            } else {
                empty()
            }
        }),
    )))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn only_a_confirmed_device_panel_survives_a_same_epoch_readiness_gap() {
    let event =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let sidecar = arkret_sdk::RealmId::from_event_id(&event(2));
    let reviewed = HostedSidecarState {
        trace_id: "device-review".into(),
        controller_account_id: crate::test_support::AccountFixture::new("did:web:alice.example")
            .build()
            .authority,
        addressed_agent_ids: vec![],
        addressed_agent_label: String::new(),
        source_realm_id: arkret_sdk::RealmId::from_event_id(&event(1)).to_string(),
        source_strand_id: arkret_sdk::StrandId::from_event_id(&event(3)).to_string(),
        sidecar_id: sidecar.clone(),
        access_readiness: arkret_sdk::SidecarAccessReadiness::Ready,
        mls_context: Some(arkret_sdk::SidecarMlsContext {
            mls_group_id: arkret_sdk::ScopeRef::Realm { realm_id: sidecar }
                .canonical_mls_group_id()
                .unwrap(),
            epoch: 1,
            genesis_event_ref: event(4),
            current_controller_device_ready: true,
        }),
        native_mls_ready: true,
        effective_endpoints: vec![],
        opened_at: arkret_canonical::Timestamp::now(),
    };
    let mut gap = reviewed.clone();
    gap.native_mls_ready = false;
    assert_eq!(panel_session(Some(gap.clone()), None), Some(gap.clone()));
    let app = glory::App::memory();
    let scope = app.scope();
    let source = scope.cage(Some(reviewed.clone()));
    let confirmed = scope.cage(None);
    let key = scope.bond(move || panel_session(source.get(), confirmed.get().as_ref()));
    let mounts = Rc::new(std::cell::Cell::new(0));
    let rendered = mounts.clone();
    app.mount(reactive_distinct(key, move |_, _| {
        rendered.set(rendered.get() + 1);
        empty()
    }))
    .unwrap();
    confirmed.revise(|slot| *slot = Some(reviewed.clone()));
    for session in [gap.clone(), reviewed.clone(), gap.clone()] {
        source.revise(|slot| *slot = Some(session));
        app.flush().unwrap();
        assert_eq!(mounts.get(), 1);
    }
    assert!(!source.get_untracked().unwrap().membership_ready());
    for change in 0..5 {
        let mut changed = gap.clone();
        match change {
            0 => changed.mls_context.as_mut().unwrap().epoch += 1,
            1 => {
                changed
                    .mls_context
                    .as_mut()
                    .unwrap()
                    .current_controller_device_ready = false
            }
            2 => changed.trace_id.push('x'),
            3 => {
                changed.controller_account_id =
                    crate::test_support::AccountFixture::new("did:web:bob.example")
                        .build()
                        .authority
            }
            _ => changed.access_readiness = arkret_sdk::SidecarAccessReadiness::EpochUpdateRequired,
        }
        assert_eq!(
            panel_session(Some(changed.clone()), Some(&reviewed)),
            Some(changed.clone())
        );
        source.revise(|slot| *slot = Some(changed));
        app.flush().unwrap();
        assert_eq!(mounts.get(), change + 2);
    }
    assert!(panel_session(None, Some(&reviewed)).is_none());
}
