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

pub(super) fn panel(
    scope: &Scope,
    ctx: Rc<InksonContext>,
    session: HostedSidecarState,
    busy: Cage<bool>,
    completed: Cage<Option<String>>,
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
        busy.revise(|v| *v = true);
        completed.revise(|v| *v = None);
        status.revise(|v| *v = ctx.tr("sidecar.devices.checking"));
        let _ = owner.spawn(async move {
            let current = || {
                busy.is_alive()
                    && ctx.session_matches(generation, &active)
                    && ctx.hosted_sidecar.get_untracked().as_ref() == Some(&session)
            };
            let result = async {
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
        });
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
