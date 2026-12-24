//! A separate owner-only input. Project drafts, attachments, mentions and
//! history anchors are intentionally absent from its interface.
use super::*;
use crate::sidecar::HostedSidecarState;

pub(super) fn panel(
    scope: &Scope,
    ctx: Rc<InksonContext>,
    session: HostedSidecarState,
    busy: Cage<bool>,
) -> View {
    let draft = scope.cage(String::new());
    let status = scope.cage(String::new());
    let owner = scope.downgrade();
    let generation = ctx.session_generation.get_untracked();
    let active = ctx.active_account.get_untracked();
    let Some(account) = active
        .as_ref()
        .filter(|account| account.authority == session.controller_account_id)
        .cloned()
    else {
        return empty();
    };
    if !session.membership_ready() || !session.effective_endpoints.is_empty() {
        let label = ctx.translated(scope, "sidecar.action.owner_only");
        return Box::new(view().fill((
            native::button(
                label,
                "btn btn-secondary sidecar-owner-only",
                scope.bond(move || !busy.get()),
                move || {
                    let Some(owner) = owner.upgrade() else { return };
                    if busy.get_untracked() || !ctx.session_matches(generation, &active) {
                        return;
                    }
                    let ctx = ctx.clone();
                    let session = session.clone();
                    let account = account.clone();
                    let active = active.clone();
                    busy.revise(|value| *value = true);
                    let _ = owner.spawn(async move {
                        let result = async {
                            let api = crate::transport::auth::authed_api_ready(
                                &ctx.base_url.get_untracked(),
                                ctx.token.get_untracked(),
                            )
                            .await?;
                            let view = garth::sidecar_query::get(
                                &api.sdk_http_client()?,
                                &account.authority,
                                &session.sidecar_id,
                                Some(&session.source_realm_id),
                            )
                            .await?;
                            anyhow::ensure!(
                                ctx.session_matches(generation, &active)
                                    && ctx.hosted_sidecar.get_untracked().as_ref()
                                        == Some(&session),
                                "Private session changed"
                            );
                            crate::mls::sidecar_bootstrap::switch_to_owner_only(
                                &api,
                                &ctx.state_store.handle(),
                                &account.authority,
                                &account.device_id,
                                &view,
                            )
                            .await
                        }
                        .await;
                        if !busy.is_alive() || !ctx.session_matches(generation, &active) {
                            return;
                        }
                        busy.revise(|value| *value = false);
                        match result {
                            Ok(view) => ctx.hosted_sidecar.revise(|open| {
                                if let Some(open) = open
                                    .as_mut()
                                    .filter(|open| open.trace_id == session.trace_id)
                                {
                                    open.retire_access();
                                    open.access_readiness = view.access_readiness;
                                    open.native_mls_ready = ctx.state_store.read(|store| {
                                        crate::sidecar::native_mls_ready_for_view(store, &view)
                                    });
                                    open.mls_context = Some(view.mls_context);
                                }
                            }),
                            Err(error) => status.revise(|value| *value = error.to_string()),
                        }
                    });
                },
            ),
            paragraph("muted sidecar-note-status", status),
        )));
    }
    let editor = native::field(
        ctx.translated(scope, "sidecar.note.placeholder"),
        "sidecar-solo-editor",
        draft,
        true,
        move |text| draft.revise(|value| *value = text),
    );
    let send = native::button(
        ctx.translated(scope, "sidecar.note.send"),
        "btn btn-secondary sidecar-solo-save",
        scope.bond(move || !busy.get() && !draft.get().trim().is_empty()),
        move || {
            if busy.get_untracked() || !ctx.session_matches(generation, &active) {
                return;
            }
            let Some(owner) = owner.upgrade() else { return };
            let body = draft.get_untracked();
            if body.trim().is_empty() {
                return;
            }
            let ctx = ctx.clone();
            let account = account.clone();
            let session = session.clone();
            let active = active.clone();
            let base = ctx.base_url.get_untracked();
            let token = ctx.token.get_untracked();
            busy.revise(|value| *value = true);
            let _ = owner.spawn(async move {
                let result = async {
                    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
                    let api =
                        crate::transport::auth::authed_api_ready(&base, token.clone()).await?;
                    let view = garth::sidecar_query::get(
                        &api.sdk_http_client()?,
                        &account.authority,
                        &session.sidecar_id,
                        Some(&session.source_realm_id),
                    )
                    .await?;
                    fence.check()?;
                    anyhow::ensure!(
                        draft.is_alive()
                            && ctx.session_matches(generation, &active)
                            && view.effective_endpoints.is_empty()
                            && session.mls_context.as_ref() == Some(&view.mls_context),
                        "Solo audience changed. Review your note before saving."
                    );
                    submit_private_sidecar_message(
                        ctx.clone(),
                        &base,
                        token,
                        account.authority.principal_id.as_str(),
                        &account.authority,
                        &account.device_id,
                        &session.source_realm_id,
                        PrivateOrigin::SoloNote {
                            trace: &session.trace_id,
                        },
                        &body,
                        ctx.state_store.clone(),
                        &view,
                    )
                    .await
                }
                .await;
                if !draft.is_alive() || !ctx.session_matches(generation, &active) {
                    return;
                }
                busy.revise(|value| *value = false);
                let message = match result {
                    Ok(accepted) => {
                        if draft.get_untracked() == body {
                            draft.revise(|value| value.clear());
                        }
                        crate::i18n::tr(if accepted.history_pending.is_some() {
                            "sidecar.note.refresh"
                        } else {
                            "sidecar.note.saved"
                        })
                    }
                    Err(error) => error.to_string(),
                };
                status.revise(|value| *value = message);
            });
        },
    );
    Box::new(view().class("sidecar-solo-notes").fill((
        editor,
        send,
        paragraph("muted sidecar-note-status", status),
    )))
}
