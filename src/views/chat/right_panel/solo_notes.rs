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
    if !session.reviewed_audience.as_ref().is_some_and(|cut| {
        cut.mode == arkret_sdk::SidecarAudienceMode::Solo && session.membership_ready()
    }) {
        return empty();
    }
    let draft = scope.cage(String::new());
    let status = scope.cage(String::new());
    let refresh = scope.cage(0u64);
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
    let history = {
        let ctx = ctx.clone();
        let session = session.clone();
        let active = active.clone();
        let device = account.device_id.clone();
        let notes = scope.bond(move || {
            let _ = ctx.state_revision.get();
            let _ = refresh.get();
            if !ctx.session_matches(generation, &active) {
                return Vec::new();
            }
            ctx.state_store.read(|store| {
                let realm = session.sidecar_id.as_str();
                let Ok((_, histories)) = store.verified_sidecar_inputs(realm) else {
                    return Vec::new();
                };
                let Some(rows) = histories.get(realm) else {
                    return Vec::new();
                };
                let owner = &session.controller_account_id;
                let (Some(cut), Some(revision), Some(live)) = (
                    session.reviewed_audience.as_ref(),
                    session.reviewed_audience_revision,
                    store.live_sidecar_audience(realm),
                ) else {
                    return Vec::new();
                };
                let Ok(selection) = garth::sidecar_send::solo_history(
                    owner,
                    &session.sidecar_id,
                    cut,
                    revision,
                    live,
                    rows.iter().map(|row| &row.event),
                ) else {
                    return Vec::new();
                };
                let events = selection
                    .into_iter()
                    .map(serde_json::to_value)
                    .collect::<std::result::Result<Vec<_>, _>>();
                let Ok(events) = events else {
                    return Vec::new();
                };
                model::chat_messages_from_events_with_sidecar(
                    realm,
                    &events,
                    Some(store),
                    Some((owner, owner.principal_id.as_str(), &device)),
                )
                .into_iter()
                .filter(|message| !message.redacted)
                .map(|message| message.body)
                .collect::<Vec<_>>()
            })
        });
        reactive_distinct(notes, |_, notes| {
            Box::new(
                view().fill(
                    notes
                        .into_iter()
                        .map(|body| paragraph("sidecar-solo-note", body))
                        .collect::<Vec<View>>(),
                ),
            )
        })
    };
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
                            && session.reviewed_audience.as_ref()
                                == Some(&view.participant_authority)
                            && session.reviewed_audience_revision
                                == Some(view.audience_state.audience_revision)
                            && session.mls_context == view.mls_context,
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
                        refresh.revise(|value| *value = value.wrapping_add(1));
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
        history,
        editor,
        send,
        paragraph("muted sidecar-note-status", status),
    )))
}
