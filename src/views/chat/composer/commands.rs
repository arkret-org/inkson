//! Target-owned composer commands and exact submission recovery.
//!
//! Every one of these ran as an inline `super::super::task::dispatch(async move { … })` inside an
//! `onclick` or `ondrop` — the three message-send paths among them, the
//! longest over four hundred lines deep in the nesting.
//!
//! Several ran twice: the compact and wide composer layouts each carried their
//! own byte-identical copy of the poll send and of the owned-agent sidecar
//! route, so a fix to one could miss the other. There is one copy of each
//! here, and the layouts call it.
//!
//! The send paths take a request value rather than a positional argument list.
//! That is not cosmetic: each call site used to clone the same handful of
//! strings under a dozen different names (`actor` / `actor_for_retry` /
//! `actor_for_store`, `body_for_resolve` / `_for_store` / `_for_restore`)
//! purely because every one had to be moved into the async block separately.

use super::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod context_tests;

/// Keep the submitted text recoverable until the original target receives a
/// committed result or the durable exact-byte queue takes ownership. Only a
/// definite failure restores an empty composer; pending submissions must not
/// invite duplicate authoring, and new text always remains the current draft.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ComposerSubmissionState {
    Recoverable,
    DurablePending,
    Committed,
}

struct PendingComposerDraft {
    draft: Cage<String>,
    pending: Cage<std::collections::BTreeMap<String, String>>,
    operation: String,
    body: String,
    submission: ComposerSubmissionState,
    attachments: Cage<Vec<crate::attachments::DraftAttachment>>,
    attachment_ids: Vec<String>,
}

impl PendingComposerDraft {
    fn new(controller: ChatController, operation: &str, body: &str) -> Self {
        controller.draft_edited.revise(|edited| *edited = true);
        let pending = controller.pending_drafts;
        pending.revise(|value| value.insert(operation.to_owned(), body.to_owned()));
        Self {
            draft: controller.draft,
            pending,
            operation: operation.to_owned(),
            body: body.to_owned(),
            submission: ComposerSubmissionState::Recoverable,
            attachments: controller.attachments,
            attachment_ids: controller
                .attachments
                .get_untracked()
                .iter()
                .map(|a| a.id.clone())
                .collect(),
        }
    }

    fn record_send_status(&mut self, status: garth::SendQueueStatus) {
        // Borrow the whole guard so async closures retain its Drop state until
        // submission completes, rather than capturing only a state field.
        self.submission = match status {
            garth::SendQueueStatus::Committed => ComposerSubmissionState::Committed,
            garth::SendQueueStatus::Queued
            | garth::SendQueueStatus::Forwarding
            | garth::SendQueueStatus::AwaitingConfirmation => {
                ComposerSubmissionState::DurablePending
            }
            garth::SendQueueStatus::Rejected
            | garth::SendQueueStatus::Withdrawn
            | garth::SendQueueStatus::Failed
            | garth::SendQueueStatus::Cancelled => ComposerSubmissionState::Recoverable,
        };
    }

    fn record_failure(&mut self, failure: &garth::MessageAuthoringFailure) {
        if failure.recovery() == garth::MessageAuthoringRecovery::ReplayExactSubmission {
            // The original queue and optimistic row own this pending result.
            // Remove our transient draft reservation without making it editable.
            self.submission = ComposerSubmissionState::DurablePending;
        }
    }
}

impl Drop for PendingComposerDraft {
    fn drop(&mut self) {
        if self.submission != ComposerSubmissionState::Recoverable {
            let _ = self.attachments.try_revise(|attachments| {
                attachments.retain(|a| !self.attachment_ids.contains(&a.id))
            });
        }
        let _ = self
            .pending
            .try_revise(|pending| pending.remove(&self.operation));
        if self.submission == ComposerSubmissionState::Recoverable {
            let _ = self.draft.try_revise(|draft| {
                if draft.is_empty() {
                    *draft = self.body.clone();
                }
            });
        }
    }
}

/// Attachment bytes are independent of the message caption. Account, Device,
/// conversation and monotonic target revisions still fence every async step.
struct AttachmentUploadTarget {
    generation: u64,
    upload_revision: u64,
    selection_revision: u64,
    target_revision: u64,
    strand: String,
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
}

impl AttachmentUploadTarget {
    fn owns_upload(
        &self,
        session: &crate::presentation::InksonContext,
        controller: ChatController,
    ) -> bool {
        session.session_generation.get_untracked() == self.generation
            && controller.attachment_upload_revision.get_untracked() == self.upload_revision
            && controller.attachment_target_revision.get_untracked() == self.target_revision
            && session
                .active_account
                .get_untracked()
                .as_ref()
                .is_some_and(|account| {
                    account.authority == self.authority && account.device_id == self.device
                })
    }

    fn is_current(
        &self,
        session: &crate::presentation::InksonContext,
        controller: ChatController,
    ) -> bool {
        self.owns_upload(session, controller)
            && controller.selected_channel.get_untracked() == self.strand
            && controller.selection_revision.get_untracked() == self.selection_revision
    }

    fn mark_interrupted(
        &self,
        session: &crate::presentation::InksonContext,
        controller: ChatController,
    ) -> bool {
        // Only the retained owning composer may offer a retry. This does not
        // revive the old upload or publish any result from its stale response.
        if !self.owns_upload(session, controller)
            || controller.draft_strand_id.get_untracked() != self.strand
            || !controller
                .attachments
                .get_untracked()
                .iter()
                .any(|draft| draft.pending)
        {
            return false;
        }
        controller
            .compose_upload_failed
            .revise(|value| *value = true);
        controller.compose_upload_status.revise(|value| {
            *value = "Attachment upload interrupted; retry to continue.".into();
        });
        true
    }
}

/// Everything the typing signal is addressed with. The throttle calls back on
/// both edges, so this is built once per keystroke burst and reused.
#[derive(Clone)]
pub(super) struct TypingSignalTarget {
    pub session_ttl: jiff::SignedDuration,
    pub base_url: String,
    pub realm_id: String,
    pub strand_id: String,
    pub authority: arkret_sdk::AccountId,
    pub device_id: arkret_sdk::DeviceId,
    pub material: crate::signal::SignalKeyMaterial,
    pub store: crate::runtime::input::StateStoreHandle,
}

/// Announce (or withdraw) typing presence for the selected Strand.
///
/// Send failures are deliberately ignored: presence is advisory, and a status
/// line for a dropped typing indicator would be noise on every flaky keystroke.
pub(super) fn send_typing_signal(target: TypingSignalTarget, api_token: String, typing: bool) {
    super::super::task::dispatch(async move {
        let TypingSignalTarget {
            session_ttl,
            base_url,
            realm_id,
            strand_id,
            authority,
            device_id,
            material,
            store,
        } = target;
        let _ =
            crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
                sub.with_session_ttl(session_ttl).send_scope_signal(
                    arkret_sdk::ScopeRef::Realm {
                        realm_id: arkret_sdk::RealmId::new(realm_id)?,
                    },
                    &authority,
                    &device_id,
                    &material,
                    &crate::signal::SignalPayload::Typing {
                        target_ref:arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {strand_id: arkret_sdk::StrandId::new(strand_id)?},
                        typing,
                    },
                    &store,
                )
                .await
            })
            .await;
    });
}

/// Submit a poll and adopt the accepted Message identity for its optimistic row.
#[allow(clippy::too_many_arguments)]
pub(super) fn send_poll(
    controller: ChatController,
    base_url: String,
    api_token: String,
    operation: crate::operation::LocalOperation,
    protection: super::super::poll_submission::PollSubmissionContext,
    local_message_id: String,
    realm_id: String,
    strand_id: String,
) {
    let messages = controller.messages;
    let poll_cards = controller.poll_cards;
    let status_msg = controller.status_msg;
    let Some(application) = application_context(controller) else {
        return;
    };
    let state_store = application.state_store.clone();
    super::super::task::dispatch(async move {
        let result =
            crate::transport::auth::with_authed_api(&base_url, api_token, |api| async move {
                super::super::poll_submission::submit_poll_operation(
                    &api,
                    state_store,
                    &protection,
                    &operation,
                    &realm_id,
                    &strand_id,
                    Vec::new(), // newly created poll has no accepted response head
                )
                .await
            })
            .await;
        match result {
            Ok(event_id) => {
                let message_ref = crate::messaging::polls::poll_message_ref(
                    &arkret_sdk::EventKind::MessageCreate,
                    &event_id,
                );
                messages.revise(|values| {
                    if let Some(found) = values
                        .iter_mut()
                        .find(|candidate| candidate.matches_id_or_protocol(&local_message_id))
                    {
                        found.protocol_message_id = message_ref.clone();
                        found.pending = false;
                        found.failed = false;
                        found.error = None;
                    }
                });
                poll_cards.revise(|values| {
                    if let Some(card) = values
                        .iter_mut()
                        .find(|card| card.message_id == local_message_id)
                        && let Some(message_ref) = message_ref
                    {
                        card.poll_ref = arkret_sdk::MessageId::new(message_ref).ok();
                    }
                });
                {
                    let next_value = "Poll sent".to_owned();
                    status_msg.revise(|value| *value = next_value);
                };
            }
            Err(error) => {
                let error_text = error.display();
                messages.revise(|values| {
                    if let Some(found) = values
                        .iter_mut()
                        .find(|candidate| candidate.matches_id_or_protocol(&local_message_id))
                    {
                        found.pending = false;
                        found.failed = true;
                        found.error = Some(format!("Poll send failed: {error_text}"));
                    }
                });
                {
                    let next_value = format!("Poll send failed: {error_text}");
                    status_msg.revise(|value| *value = next_value);
                };
            }
        }
    });
}

/// Everything the owned-agent sidecar route needs from the composer.
///
/// The compact and wide layouts each used to build these fifteen values under
/// their own local names and then run their own copy of the routine below.
pub(super) struct OwnedSidecarRoute {
    pub base_url: String,
    pub api_token: String,
    /// Correlates the reserve request with its `sidecar.route.requested` log
    /// line, and travels into the opened session.
    pub trace_id: String,
    pub realm_id: String,
    pub strand_id: String,
    pub actor: String,
    pub authority: arkret_sdk::AccountId,
    pub controller_did: arkret_sdk::Did,
    pub device_id: arkret_sdk::DeviceId,
    pub mentions_enabled: bool,
    pub mentions: Vec<MentionNode>,
    pub body: String,
    pub draft_at_send: String,
    pub participants: Vec<SpaceParticipant>,
}

/// Any intervening draft/binding/Strand write cancels delayed automatic Send,
/// including editing and restoring exactly the same visible text.
pub(super) struct PendingSidecarDraftFence {
    draft: Cage<String>,
    picker: Cage<crate::messaging::mentions::MentionPickerState>,
    strand: Cage<String>,
    pub(super) versions: Option<(u64, u64, u64)>,
}
impl PendingSidecarDraftFence {
    pub(super) fn capture(
        draft: Cage<String>,
        picker: Cage<crate::messaging::mentions::MentionPickerState>,
        strand: Cage<String>,
    ) -> Self {
        let versions = draft
            .try_version()
            .ok()
            .zip(picker.try_version().ok())
            .zip(strand.try_version().ok())
            .map(|((draft, picker), strand)| (draft, picker, strand));
        Self {
            draft,
            picker,
            strand,
            versions,
        }
    }
    pub(super) fn finish(self) -> bool {
        self.is_current()
    }
    fn is_current(&self) -> bool {
        self.versions.is_some()
            && self.versions
                == self
                    .draft
                    .try_version()
                    .ok()
                    .zip(self.picker.try_version().ok())
                    .zip(self.strand.try_version().ok())
                    .map(|((draft, picker), strand)| (draft, picker, strand))
    }
}

/// One plaintext chat send, from the optimistic row to the accepted receipt.
///
/// The call site used to clone the same six values under eleven names
/// (`actor` / `actor_for_retry` / `actor_for_store`, `body_for_resolve` /
/// `_for_store` / `_for_restore`, and so on) because each had to be moved into
/// the async block separately. Naming them once here is what removes that.
pub(super) struct PlaintextSendRequest {
    pub base_url: String,
    pub api_token: String,
    pub wait_for: Option<String>,
    pub realm_id: String,

    pub strand_id: String,
    pub actor: String,
    /// Holder-local id of the optimistic row, and the message id the Event
    /// carries until the server names it.
    pub local_id: String,
    pub body: String,
    pub reply_to: Option<String>,
    pub mentions: Vec<MentionNode>,
    pub shared_agent_targets: Vec<arkret_sdk::AccountId>,
}

/// Show exactly what stopped one message, and leave the row in the state that
/// matches it.
///
/// A submission whose result is unknown stays pending: the exact signed bytes
/// are durable and the drain owns them, so marking the bubble failed would
/// invite the user to author a duplicate of a message that may already exist.
pub(super) fn present_chat_send_failure(
    messages: Cage<Vec<ChatMessage>>,
    status_msg: Cage<String>,
    chat_draft: Cage<String>,
    local_id: &str,
    body: &str,
    failure: &garth::MessageAuthoringFailure,
) {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(error = %failure, "ordinary message authoring failed");
    let message = crate::i18n::tr(chat_authoring_failure_message(failure));
    if matches!(
        failure,
        garth::MessageAuthoringFailure::SubmissionOutcomeUnknown { .. }
    ) {
        {
            let next_value = message;
            status_msg.revise(|value| *value = next_value);
        };
        return;
    }
    if matches!(
        failure,
        garth::MessageAuthoringFailure::Refused { code, .. } if code == "space_membership_denied"
    ) {
        messages.revise(|value| value.retain(|candidate| candidate.id != local_id));
        if chat_draft.get().trim().is_empty() {
            {
                let next_value = body.to_owned();
                chat_draft.revise(|value| *value = next_value);
            };
        }
        {
            let next_value = message;
            status_msg.revise(|value| *value = next_value);
        };
        return;
    }
    super::super::model::fail_optimistic_chat_send(
        messages, chat_draft, status_msg, local_id, body, message,
    );
}

/// Mark the optimistic row for `local_id` failed with `error`.
///
/// Three of the plaintext path's exit arms wrote the same three fields on the
/// same lookup; a fourth arm that forgets one of them leaves a bubble
/// spinning forever.
fn fail_optimistic_send_row(messages: Cage<Vec<ChatMessage>>, local_id: &str, error: String) {
    messages.revise(|values| {
        if let Some(found) = values
            .iter_mut()
            .find(|candidate| candidate.matches_id_or_protocol(local_id))
        {
            found.pending = false;
            found.failed = true;
            found.error = Some(error);
        }
    });
}

/// One message sent into an active private sidecar, routed back to the source
/// Strand it was composed in.
pub(super) struct SidecarSendRequest {
    pub base_url: String,
    pub api_token: String,
    pub session: crate::sidecar::HostedSidecarState,
    pub addressed_agent_ids: Vec<String>,
    pub draft_at_send: String,
    /// Strand the routed copy is addressed to inside the sidecar.
    pub sidecar_strand_id: String,
    /// Newest source-Strand Event the routed message anchors to, when one has
    /// been seen.
    pub source_event_id: Option<String>,
    pub actor: String,
    pub authority: arkret_sdk::AccountId,
    pub device_id: arkret_sdk::DeviceId,
    pub local_id: String,
    pub body: String,
    pub mentions: Vec<MentionNode>,
}

/// One encrypted chat send: build the MLS payload, submit it, and persist the
/// author's own plaintext into the actor-private sidecar.
///
/// The author cannot decrypt their own ciphertext on a later device, so the
/// sidecar copy is what makes their own messages readable after a reload. It
/// is written from the accepted receipt, which is the first point the
/// protocol message id exists.
pub(super) struct EncryptedSendRequest {
    pub base_url: String,
    pub api_token: String,
    pub wait_for: Option<String>,
    pub realm_id: String,

    pub strand_id: String,
    pub actor: String,
    pub authority: arkret_sdk::AccountId,
    pub device_id: arkret_sdk::DeviceId,
    /// Holder-local id of the optimistic row.
    pub message_id: String,
    pub body: String,
    pub reply_to: Option<String>,
    pub mentions: Vec<MentionNode>,
    pub shared_agent_targets: Vec<arkret_sdk::AccountId>,
    /// Present only when the MLS backup prompt is mounted; a first encrypted
    /// write arms it.
    pub backup_trigger_signal: Option<Cage<bool>>,
}

#[cfg(test)]
mod pending_sidecar_draft_tests;

mod encrypted_message;
use encrypted_message::application_context;
pub(super) use encrypted_message::send_encrypted_message;

mod sidecar_message;
pub(super) use sidecar_message::send_sidecar_message;
use sidecar_message::send_sidecar_message_with_hosted;

mod plaintext;
pub(super) use plaintext::send_plaintext_message;

mod sidecar_routing;
#[cfg(test)]
use sidecar_routing::matches_private_recipient;
use sidecar_routing::require_current_private_targets;
pub(super) use sidecar_routing::route_to_owned_sidecar;

mod uploads;
pub(super) use uploads::{AttachmentUpload, discard_draft_attachment, upload_dropped_attachments};
