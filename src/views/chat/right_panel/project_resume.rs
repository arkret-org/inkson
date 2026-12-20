//! An ephemeral, owner-only review. Nothing in this panel mutates the
//! effective audience from a project preview. Only a second explicit action can resume.
use garth::sidecar_resume::{ProjectStatus, Review};

use super::*;
use crate::sidecar::HostedSidecarState;
use crate::transport::auth::AuthoringSessionFence;

pub(super) fn panel(
    scope: &Scope,
    ctx: Rc<InksonContext>,
    session: HostedSidecarState,
    busy: Cage<bool>,
) -> View {
    let review = scope.cage(None::<Review>);
    let status = scope.cage(String::new());
    let generation = ctx.session_generation.get_untracked();
    let account = ctx.active_account.get_untracked();
    let Some(active) = account.as_ref() else {
        return empty();
    };
    if active.authority != session.controller_account_id {
        return empty();
    }
    let base = ctx.base_url.get_untracked();
    let owner = scope.downgrade();
    let current = {
        let ctx = ctx.clone();
        let session = session.clone();
        let base = base.clone();
        move || {
            review.is_alive()
                && busy.is_alive()
                && ctx.session_matches(generation, &account)
                && ctx.base_url.get_untracked() == base
                && ctx
                    .hosted_sidecar
                    .get_untracked()
                    .as_ref()
                    .is_some_and(|hosted| {
                        hosted.trace_id == session.trace_id
                            && hosted.sidecar_id == session.sidecar_id
                            && hosted.controller_account_id == session.controller_account_id
                            && hosted
                                .matches_route(&session.source_realm_id, &session.source_strand_id)
                    })
        }
    };
    let controls = reactive_distinct(review, move |scope, proposed| {
        let mut rows = Vec::<View>::new();
        let press = {
            let owner = owner.clone();
            let base = base.clone();
            let session = session.clone();
            let current = current.clone();
            let ctx = ctx.clone();
            let displayed = proposed.clone();
            move |action: Action| {
                if busy.get_untracked() || !current() || review.get_untracked() != displayed {
                    return;
                }
                let Some(owner) = owner.upgrade() else { return };
                let session = session.clone();
                let base = base.clone();
                let current = current.clone();
                let ctx = ctx.clone();
                let token = ctx.token.get_untracked();
                busy.revise(|value| *value = true);
                status.revise(|value| value.clear());
                let _ = owner.spawn(async move {
                    let result =
                        crate::transport::auth::with_event_submitter(&base, token, |submitter| {
                            perform(
                                submitter,
                                &session,
                                action,
                                ctx.state_store.handle(),
                                &current,
                            )
                        })
                        .await;
                    if !current() {
                        return;
                    }
                    busy.revise(|value| *value = false);
                    match result {
                        Ok(Effect::Display(preview)) => {
                            review.revise(|value| *value = Some(preview))
                        }
                        Ok(Effect::Reconcile { revision, message }) => {
                            review.revise(|value| *value = None);
                            status.revise(|value| *value = crate::i18n::tr(message));
                            // Invalidate pre-transition views, then let the shared restore
                            // loop maintain and confirm the group across restarts.
                            ctx.hosted_sidecar.revise(|value| {
                                if let Some(open) = value {
                                    open.retire_audience(revision);
                                }
                            });
                        }
                        Err(error) => {
                            review.revise(|value| *value = None);
                            status.revise(|value| *value = error.display());
                        }
                    }
                });
            }
        };
        if let Some(proposal) = proposed {
            let target = &proposal.candidate().participant_authority;
            rows.push(paragraph(
                "sidecar-resume-protection",
                crate::i18n::tr_args(
                    "sidecar.action.resume_protection",
                    &[
                        ("project", target.source_realm_id.to_string()),
                        ("private", target.realm_id.to_string()),
                    ],
                ),
            ));
            if target.agents().is_empty() {
                rows.push(paragraph(
                    "sidecar-resume-empty",
                    crate::i18n::tr("sidecar.action.resume_empty"),
                ));
            }
            for agent in target.agents() {
                rows.push(paragraph(
                    "mono sidecar-resume-recipient",
                    crate::i18n::tr_args(
                        "sidecar.action.resume_recipient",
                        &[
                            ("agent", agent.agent_account_id.principal_id.to_string()),
                            ("station", agent.agent_account_id.station_id.to_string()),
                            ("generation", agent.admission_generation.to_string()),
                        ],
                    ),
                ));
            }
            rows.push(Box::new(
                sapid::button()
                    .unstyled()
                    .class("btn btn-secondary sidecar-resume-cancel")
                    .label(ctx.translated(scope, "sidecar.action.resume_cancel"))
                    .enabled(scope.bond(move || !busy.get()))
                    .on_press(move || review.revise(|value| *value = None)),
            ));
            rows.push(Box::new(
                sapid::button()
                    .unstyled()
                    .variant(sapid::ButtonVariant::Secondary)
                    .class("btn btn-secondary sidecar-resume-confirm")
                    .label(ctx.translated(scope, "sidecar.action.resume_confirm"))
                    .enabled(scope.bond(move || !busy.get()))
                    .on_press(move || press(Action::Confirm(proposal.clone()))),
            ));
        } else {
            let mode = session.reviewed_audience.as_ref().map(|cut| cut.mode);
            if mode != Some(arkret_sdk::SidecarAudienceMode::Solo) {
                let begin = press.clone();
                rows.push(Box::new(
                    sapid::button()
                        .unstyled()
                        .variant(sapid::ButtonVariant::Secondary)
                        .class("btn btn-secondary sidecar-solo-button")
                        .label(ctx.translated(scope, "sidecar.action.solo_begin"))
                        .enabled(scope.bond(move || !busy.get()))
                        .on_press(move || begin(Action::BeginSolo)),
                ));
            }
            if mode != Some(arkret_sdk::SidecarAudienceMode::Project) {
                rows.push(Box::new(
                    sapid::button()
                        .unstyled()
                        .variant(sapid::ButtonVariant::Secondary)
                        .class("btn btn-secondary sidecar-resume-button")
                        .label(ctx.translated(scope, "sidecar.action.resume_review"))
                        .enabled(scope.bond(move || !busy.get()))
                        .on_press(move || press(Action::Review)),
                ));
            }
        }
        Box::new(view().class("actions sidecar-project-resume").fill(rows)) as View
    });
    let message = reactive_distinct(status, |_, message| {
        if message.is_empty() {
            empty()
        } else {
            paragraph("muted sidecar-resume-status", message)
        }
    });
    Box::new(view().fill((controls, message)))
}

enum Action {
    BeginSolo,
    Review,
    Confirm(Review),
}

enum Effect {
    Display(Review),
    Reconcile {
        revision: u64,
        message: &'static str,
    },
}

async fn perform(
    submitter: crate::event_submit::EventSubmitter,
    session: &HostedSidecarState,
    action: Action,
    state: crate::runtime::input::StateStoreHandle,
    current: impl Fn() -> bool,
) -> anyhow::Result<Effect> {
    let fence = AuthoringSessionFence::capture()?;
    let check = || {
        fence.check()?;
        anyhow::ensure!(
            current() && fence.belongs_to_account(&session.controller_account_id),
            "Private session changed"
        );
        Ok::<_, anyhow::Error>(())
    };
    check()?;
    let owner = &session.controller_account_id;
    let submitter = submitter
        .with_authority(owner.clone())
        .with_state_store(state.clone());
    let http = submitter.http();
    let (intent, expected, proposal) = match action {
        Action::Review => {
            let preview =
                Review::load(http, owner, &session.sidecar_id, &session.source_realm_id).await?;
            check()?;
            anyhow::ensure!(
                session.accepts_audience_revision(preview.candidate().expected_audience_revision),
                "Private audience has not caught up yet"
            );
            return Ok(Effect::Display(preview));
        }
        Action::BeginSolo => {
            let view = garth::sidecar_query::get(
                http,
                owner,
                &session.sidecar_id,
                Some(&session.source_realm_id),
            )
            .await?;
            check()?;
            let revision = view.audience_state.audience_revision;
            anyhow::ensure!(
                session
                    .reviewed_audience_revision
                    .is_none_or(|expected| expected == revision),
                "Private audience changed. Review it again."
            );
            (garth::sidecar_solo::begin(&view)?, revision, None)
        }
        Action::Confirm(proposal) => {
            let intent = proposal.confirm(http).await?;
            (
                intent,
                proposal.candidate().expected_audience_revision,
                Some(proposal),
            )
        }
    };
    check()?;
    anyhow::ensure!(
        session.accepts_audience_revision(expected),
        "Private audience has not caught up yet"
    );
    let revision = expected
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Audience revision exhausted"))?;
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let progress = submitter
        .submit_sdk_event(&crate::operation::LocalOperation::new(intent))
        .await?;
    check()?;
    anyhow::ensure!(
        matches!(
            progress.status,
            garth::SendQueueStatus::Queued
                | garth::SendQueueStatus::Forwarding
                | garth::SendQueueStatus::AwaitingConfirmation
                | garth::SendQueueStatus::Committed
        ),
        "Private transition failed: {}",
        progress
            .rejection_reason_code
            .as_deref()
            .unwrap_or("not accepted")
    );
    let Some(proposal) = proposal else {
        return Ok(Effect::Reconcile {
            revision,
            message: "sidecar.action.solo_pending",
        });
    };
    let mut message = "sidecar.action.resume_pending";
    if progress.is_committed() {
        let history = crate::realm_events_engine::refresh_sidecar_history(
            http,
            owner,
            epoch,
            &session.sidecar_id,
            state,
            || check().is_ok(),
        )
        .await;
        check()?;
        let latest = garth::sidecar_query::get(
            http,
            owner,
            &session.sidecar_id,
            Some(&session.source_realm_id),
        )
        .await;
        check()?;
        if history.is_ok()
            && latest
                .as_ref()
                .is_ok_and(|view| matches!(proposal.status(view), Ok(ProjectStatus::StationReady)))
        {
            message = "sidecar.action.resume_accepted";
        }
    }
    Ok(Effect::Reconcile { revision, message })
}
