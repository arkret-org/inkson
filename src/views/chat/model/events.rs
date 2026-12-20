use std::collections::BTreeMap;

use arkret_models_collaboration::objects::productivity::PinCurrentValue;
use arkret_wire::event_kind_str;

use super::*;
#[cfg(test)]
pub(crate) use crate::state::projection::message_ops::message_operations_from_events;
// The message-candidate walkers + raw-operation
// extraction moved to `crate::state::projection::message_ops` (they are the sync
// engine's ingest step, not chat rendering). Re-exported so every existing
// chat-model consumer keeps resolving through this module.
pub(crate) use crate::state::projection::message_ops::{
    actor_principal_from_value, first_string_in_candidates, message_actor_from_candidates,
    message_candidates, message_kind_is_create, message_kind_is_revise, value_string_at,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplyQuotePreview {
    pub author_name: String,
    pub body: String,
    pub is_ghost: bool,
}

pub(crate) fn message_is_ghost_authored(message: &ChatMessage) -> bool {
    message
        .actor_id
        .as_ref()
        .is_some_and(|actor| actor.as_realm_ghost_id().is_some())
}

pub(crate) fn chat_reply_quote_preview_attributed(
    messages: &[ChatMessage],
    reply_id: &str,
    principal_id: &str,
    account_display_name: &str,
    participants: &[SpaceParticipant],
) -> Option<ReplyQuotePreview> {
    let quoted = messages
        .iter()
        .find(|m| m.matches_id_or_protocol(reply_id))?;
    let author_name = sender_display_label(
        &quoted.sender,
        principal_id,
        account_display_name,
        participants,
    );
    let body = if quoted.redacted {
        "[Message redacted]".to_owned()
    } else {
        quoted.body.clone()
    };
    Some(ReplyQuotePreview {
        author_name,
        body,
        is_ghost: message_is_ghost_authored(quoted),
    })
}

#[cfg(test)]
pub(crate) fn chat_reply_quote_preview(
    messages: &[ChatMessage],
    reply_id: &str,
    principal_id: &str,
    account_display_name: &str,
    participants: &[SpaceParticipant],
) -> Option<(String, String)> {
    let preview = chat_reply_quote_preview_attributed(
        messages,
        reply_id,
        principal_id,
        account_display_name,
        participants,
    )?;
    Some((preview.author_name, preview.body))
}

pub(crate) fn watch_level_label_key(level: WatchLevel) -> &'static str {
    match level {
        WatchLevel::MentionsOnly => "chat.watch_level.mentions_only",
        WatchLevel::Participating => "chat.watch_level.participating",
        WatchLevel::All => "chat.watch_level.all",
        WatchLevel::Muted => "chat.watch_level.muted",
    }
}

/// Detect the per-message redaction tombstone surfaced by coland on the sync
/// timeline (spec strand-and-message.md §9). The server folds a redacted
/// `ak.message.create` into a tombstone form carrying `redacted: true` /
/// `state: "redacted"`, so a receiver rebuilding the timeline renders the
/// tombstone instead of either dropping the row or leaking the plaintext.
pub(crate) fn message_is_redaction_tombstone(candidates: &[&Value]) -> bool {
    candidates.iter().any(|candidate| {
        candidate.get("redacted").and_then(Value::as_bool) == Some(true)
            || value_string_at(candidate, &["state"]) == Some("redacted")
    })
}

pub(crate) fn local_redaction_tombstone_for_message(
    message: &ChatMessage,
    redacted_at: arkret_canonical::Timestamp,
    redaction_ref: Option<&str>,
) -> Value {
    let actor_id = message.actor_id.clone();
    let mut event = json!({
        "kind": event_kind_str::MESSAGE_CREATE,
        "event_id": message.id.clone(),
        "realm_id": message.realm_id.clone(),
        "strand_id": message.strand_id.clone(),
        "actor_id": actor_id,
        "created_at": arkret_sdk::canonical::format_timestamp_canonical(redacted_at),
    });
    if let Some(message_id) = message
        .protocol_message_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && let Some(object) = event.as_object_mut()
    {
        object.insert(
            "message_id".to_owned(),
            Value::String(message_id.to_owned()),
        );
    }
    arkret_sdk::events::redaction_tombstone_message_value(&mut event, redacted_at, redaction_ref);
    event
}

#[derive(Clone, Debug)]
struct MessageRedactionMarker {
    target_ref: String,
    redacted_at: arkret_canonical::Timestamp,
    redaction_ref: Option<String>,
}

fn redaction_payload_candidate(event: &Value) -> &Value {
    event
        .get("payload")
        .or_else(|| event.get("content"))
        .or_else(|| event.get("body"))
        .unwrap_or(event)
}

fn message_redaction_marker_from_event(event: &Value) -> Option<MessageRedactionMarker> {
    let candidates = message_candidates(event);
    let kind = candidates
        .iter()
        .find_map(|candidate| value_string_at(candidate, &["kind", "event_kind", "type"]))?;
    if kind != event_kind_str::MESSAGE_REDACT && kind != event_kind_str::REDACTION {
        return None;
    }
    let payload = redaction_payload_candidate(event);
    // Each redaction payload class registers exactly one target carrier:
    // `message_redact_payload.message_id` and
    // `cross_object_redaction_payload.target_ref`. The two member names are
    // disjoint, so this is a per-kind lookup, not a fallback chain.
    let target_ref = ["message_id", "target_ref"]
        .into_iter()
        .find_map(|key| payload.get(key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && (value.starts_with("ak:event:") || value.starts_with("ak:message:"))
        })?
        .to_owned();
    let redaction_ref = value_string_at(event, &["event_id", "id"])
        .or_else(|| value_string_at(payload, &["event_id", "id"]))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let redacted_at = first_string_in_candidates(&candidates, &["created_at"])
        .and_then(|created_at| created_at.parse::<arkret_canonical::Timestamp>().ok())
        .map(|timestamp| timestamp)
        .unwrap_or_else(arkret_canonical::Timestamp::now);
    Some(MessageRedactionMarker {
        target_ref,
        redacted_at,
        redaction_ref,
    })
}

fn redaction_targets_message(marker: &MessageRedactionMarker, message: &ChatMessage) -> bool {
    marker.target_ref == message.id
        || message
            .protocol_message_id
            .as_deref()
            .is_some_and(|message_id| marker.target_ref == message_id)
}

fn apply_redaction_marker_to_message(message: &mut ChatMessage, marker: &MessageRedactionMarker) {
    let tombstone = local_redaction_tombstone_for_message(
        message,
        marker.redacted_at,
        marker.redaction_ref.as_deref(),
    );
    if let Some(redacted) = chat_message_from_event(&message.realm_id, &tombstone) {
        *message = redacted;
    } else {
        message.body.clear();
        message.protocol_content = None;
        message.redacted = true;
        message.reactions.clear();
        message.mentions.clear();
        message.crypto_state = MessageCryptoState::Plaintext;
    }
}

fn apply_message_redactions(messages: &mut [ChatMessage], events: &[Value]) {
    let redactions = events
        .iter()
        .filter_map(message_redaction_marker_from_event)
        .collect::<Vec<_>>();
    if redactions.is_empty() {
        return;
    }
    for message in messages {
        if let Some(marker) = redactions
            .iter()
            .find(|marker| redaction_targets_message(marker, message))
        {
            apply_redaction_marker_to_message(message, marker);
        }
    }
}

fn push_reaction_member(reactions: &mut Vec<(String, Vec<String>)>, key: &str, actor: &str) {
    let key = key.trim();
    let actor = actor.trim();
    if key.is_empty() || actor.is_empty() {
        return;
    }
    if let Some((_, senders)) = reactions.iter_mut().find(|(existing, _)| existing == key) {
        if !senders.iter().any(|existing| existing == actor) {
            senders.push(actor.to_owned());
        }
    } else {
        reactions.push((key.to_owned(), vec![actor.to_owned()]));
    }
}

fn sort_reactions(reactions: &mut Vec<(String, Vec<String>)>) {
    for (_, senders) in reactions.iter_mut() {
        senders.sort();
        senders.dedup();
    }
    reactions.retain(|(_, senders)| !senders.is_empty());
    reactions.sort_by(|left, right| left.0.cmp(&right.0));
}

pub(in crate::views::chat) fn decrypt_verified_chat_content(
    state_store: &LocalStateStore,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    original: &arkret_sdk::Event,
    envelope: &arkret_sdk::EncryptedEnvelope,
    verified_sender_domain: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if original.scope_ref.effective_scope_key().ok() != Some(realm_id) {
        return None;
    }
    let verified_sender_domain = verified_sender_domain.or_else(|| {
        crate::mls::runtime::warn_mls_decrypt_once(
            realm_id,
            &arkret_sdk::canonical::sha256_digest(envelope.ciphertext.as_bytes()),
            envelope.encryption_context.epoch(),
            None,
            "verified sender device domain is unavailable",
        );
        None
    })?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let payload = crate::mls::runtime::encrypted_payload_from_verified_original(
        state_store,
        secure_store.as_ref(),
        authority,
        device_id,
        original,
        envelope,
        verified_sender_domain,
    )?;
    crate::mls::runtime::decrypt_application_payload_for_scope_from_verified_sender(
        state_store,
        secure_store.as_ref(),
        realm_id,
        authority,
        device_id,
        &payload,
        &original.scope_ref,
        verified_sender_domain,
    )
}

pub(crate) use crate::identity::committed_sender::{
    chat_sender_domain_from_verified_event, verified_chat_sender_domain_for_realm,
    verify_chat_envelope_proof_for_realm,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TypingActorSnapshot {
    pub(crate) actors: Vec<String>,
    pub(crate) next_expires_at_ms: Option<i64>,
}

pub(crate) type PresenceMaps = (
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, String>,
);

/// Fold durable lifecycle events onto an existing optimistic projection.
///
/// A sender can have its local `ChatMessage` before the canonical create event
/// reaches `raw_operations`, while remote reaction/revision/redaction controls
/// are already durable. Seeding the fold lets those controls resolve their
/// protocol target immediately; later canonical creates still dedupe through
/// the normal create merge path.
pub(crate) fn fold_local_state_into_chat_messages_with_sidecar(
    mut seed: Vec<ChatMessage>,
    state: &ClientLocalState,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    // Enqueue may author the final identity after the controller made its
    // local row. The authenticated holder record joins them without changing
    // signed Event bytes or claiming a covering Commit.
    for record in &state.raw_operations {
        let Some(event) = record
            .payload
            .get("event")
            .and_then(|value| serde_json::from_value::<arkret_sdk::Event>(value.clone()).ok())
            .filter(|event| event.kind == arkret_sdk::EventKind::MessageCreate)
        else {
            continue;
        };
        if record.payload.get("event_id").and_then(Value::as_str) != Some(event.event_id.as_str()) {
            continue;
        }
        if let Some(message) = seed.iter_mut().find(|message| {
            message.id == record.operation_id
                && event
                    .realm_id()
                    .is_some_and(|id| message.realm_id == id.as_str())
                && message.local_scope.as_ref() == Some(&event.scope_ref)
                && event.payload.get("strand_id").and_then(Value::as_str)
                    == Some(message.strand_id.as_str())
        }) {
            message.id = event.event_id.to_string();
            message.protocol_message_id =
                Some(arkret_sdk::MessageId::from_event_id(&event.event_id).to_string());
        }
    }
    let events = state
        .raw_operations
        .iter()
        .map(|record| {
            let mut payload = record.payload.clone();
            if payload.get("scope_ref").is_none()
                && payload.get("realm_id").is_none()
                && let Some(realm_id) = record.realm_id.as_deref()
                && let Some(object) = payload.as_object_mut()
            {
                object.insert("realm_id".to_owned(), Value::String(realm_id.to_owned()));
            }
            payload
        })
        .collect::<Vec<_>>();
    fold_event_list_into_chat_messages(seed, "", &events, state_store, decrypt_identity)
}

pub(crate) fn poll_cards_from_local_state_with_sidecar(
    realm_id: &arkret_sdk::RealmId,
    state: &ClientLocalState,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<crate::messaging::polls::PollCard> {
    let events = state
        .raw_operations
        .iter()
        .map(|record| record.payload.clone())
        .collect::<Vec<_>>();
    poll_cards_from_events_with_sidecar(realm_id, &events, state_store, decrypt_identity)
}

#[cfg(test)]
pub(crate) use crate::identity::committed_sender::verify_committed_chat_producer_proof;

mod presence;
#[cfg(any(test, not(target_arch = "wasm32")))]
pub(crate) use presence::chat_messages_from_local_state_for_realm_with_sidecar;
#[cfg(test)]
pub(crate) use presence::sync_presence_actor;
pub(crate) use presence::{
    chat_messages_from_local_state_with_sidecar, chat_messages_from_search_originals,
    presence_maps_from_sync_events, presence_projection_refresh_key,
    typing_actor_snapshot_from_signals,
};

mod polls;
pub(crate) use polls::{
    chat_messages_from_sync_realms_with_sidecar, poll_cards_from_events_with_sidecar,
    shared_message_pins_from_current,
};

mod messages;
pub(super) use messages::content_from_private_sidecar;
pub(crate) use messages::{
    chat_message_from_event, chat_message_from_event_with_sidecar,
    chat_messages_from_events_with_sidecar, decrypt_chat_encrypted_content_value,
    poll_content_from_candidates, private_exchange_message,
};
#[cfg(test)]
pub(crate) use messages::{content_format_from_value, text_body_from_value};
use messages::{fold_event_list_into_chat_messages, poll_content_from_private_sidecar};

mod reconciliation;
pub(crate) use reconciliation::merge_duplicate_create_message;
use reconciliation::{
    apply_current_reactions, canonical_message_revision_target,
    chat_messages_from_event_list_with_sidecar, fold_revision_group,
    message_created_at_from_candidates, message_protocol_message_id_from_candidates,
    message_revision_target_ref_from_candidates, ordinary_chat_event_proof,
    push_or_merge_create_message, unverified_tombstone_suppression_target,
};
