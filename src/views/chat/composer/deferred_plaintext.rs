//! A background account commit can temporarily hide a verified plaintext
//! gate. Keep one explicit Send in the mounted composer until the fresh
//! gate arrives. No message, upload, or optimistic row starts while waiting.
use super::*;
use crate::mls::send_gate::MlsSendGate;
use crate::views::secure_send::ScopeSendProbe;

// Match the pre-authoring current refresh window in await_application_current.
const REFRESH_MS: u64 = 15_000;

fn within_refresh(start: u64, now: u64) -> bool {
    now.checked_sub(start).is_some_and(|age| age < REFRESH_MS)
}

#[derive(Clone, PartialEq)]
struct Draft {
    generation: u64,
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    scope: arkret_sdk::ScopeRef,
    availability: u64,
    versions: (u64, u64, u64),
    attachments: u64,
    reply: u64,
}

pub(super) struct Activation {
    pub(super) can_wait: Bond<bool>,
    pub(super) waiting: Bond<bool>,
    pub(super) activate: Rc<dyn Fn()>,
    pub(super) cancel: Rc<dyn Fn()>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatComposerContext>,
    preview: Bond<Preview>,
    probe: Bond<ScopeSendProbe>,
    available: Cage<bool>,
    send: Rc<dyn Fn(bool)>,
) -> Activation {
    let bound = controller.draft_strand_id.get_untracked();
    let current = scope.bond(move || {
        let probe = probe.get();
        // This is continuity evidence only. A fresh successful gate and
        // normal composer admission are both mandatory before resuming.
        let target = probe.plaintext_upload_scope?;
        let preview = preview.get();
        if probe.blocked_reason.is_some()
            || preview.route != arkret_sdk::AgentMentionRoute::Shared
            || preview.upload_scope.as_ref() != Some(&target)
            || !available.get()
            || controller.selected_channel.get() != bound
            || controller.draft_strand_id.get() != bound
            || !controller.attachments.get().is_empty()
            || controller.reply_to_message.get().is_some()
            || controller.sidecar_send_pending.get()
            || controller.sidecar_route_pending.get()
        {
            return None;
        }
        let draft = controller.draft.get();
        if draft.trim().is_empty()
            || !controller
                .mention_picker_state
                .get()
                .bound_candidates(&draft)
                .is_empty()
        {
            return None;
        }
        let context = context.get();
        let account = app.active_account.get()?;
        if account.authority != context.authority
            || account.device_id != context.device_id
            || context.selected_channel_info.as_ref()?.strand_id != bound
            || !controller
                .channels
                .get()
                .iter()
                .any(|channel| channel.strand_id == bound)
            || app.state_store.read(|store| {
                store
                    .realm_pending_mls_binding_reason(&context.selected_realm_id)
                    .is_some()
            })
        {
            return None;
        }
        let phase = match probe.gate {
            None if probe.checking => Phase::Checking,
            Some(MlsSendGate::Plaintext)
                if !probe.checking && preview.plaintext && preview.plain_enabled =>
            {
                Phase::Ready
            }
            _ => return None,
        };
        let draft = Draft {
            generation: app.session_generation.get(),
            authority: account.authority,
            device: account.device_id,
            scope: target,
            availability: available.try_version().ok()?,
            versions: commands::PendingSidecarDraftFence::capture(
                controller.draft,
                controller.mention_picker_state,
                controller.selected_channel,
            )
            .versions?,
            attachments: controller.attachments.try_version().ok()?,
            reply: controller.reply_to_message.try_version().ok()?,
        };
        Some((draft, phase))
    });
    let resume = send.clone();
    let pending = scope.cage(None::<(Draft, u64)>);
    let owner = scope.downgrade();
    scope.effect(move || {
        let Some((intent, start)) = pending.get() else {
            return;
        };
        let state = current.get();
        // Timers can be suspended in a background tab. Check the deadline
        // here as well, including when an overdue result wins the wakeup.
        let live = within_refresh(start, crate::clock::now_unix_ms());
        if live && matches!(&state, Some((draft, Phase::Checking)) if draft == &intent) {
            return;
        }
        pending.revise(|value| *value = None);
        if live && matches!(state, Some((draft, Phase::Ready)) if draft == intent) {
            resume(false);
        }
    });
    Activation {
        can_wait: scope.bond(move || {
            probe.get().checking && matches!(current.get(), Some((_, Phase::Checking)))
        }),
        waiting: scope.bond(move || pending.get().is_some()),
        cancel: Rc::new(move || {
            if pending.get_untracked().is_some() {
                pending.revise(|value| *value = None);
            }
        }),
        activate: Rc::new(move || {
            if pending.get_untracked().is_some() {
                return;
            }
            if probe.get_untracked().checking
                && let Some((draft, Phase::Checking)) = current.get_untracked()
            {
                let Some(owner) = owner.upgrade() else { return };
                pending.revise(|value| *value = Some((draft, crate::clock::now_unix_ms())));
                let Ok(version) = pending.try_version() else {
                    return;
                };
                if let Err(error) = owner.spawn(async move {
                    crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(REFRESH_MS))
                        .await;
                    if pending.try_version().ok() == Some(version) {
                        let _ = pending.try_revise(|value| *value = None);
                    }
                }) {
                    pending.revise(|value| *value = None);
                    owner.report_error(error);
                }
            } else {
                send(!preview.get_untracked().plaintext);
            }
        }),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Checking,
    Ready,
}

#[test]
fn plaintext_send_during_commit_refresh_expires_even_before_a_suspended_timer_runs() {
    assert!(within_refresh(1, REFRESH_MS));
    assert!(!within_refresh(1, REFRESH_MS + 1));
    assert!(!within_refresh(1, 0));
}
