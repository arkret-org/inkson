use super::*;

pub(super) fn apply_current_reactions(
    messages: &mut [ChatMessage],
    state_store: Option<&LocalStateStore>,
) {
    for message in messages.iter_mut() {
        message.reactions.clear();
    }
    let Some(store) = state_store else {
        return;
    };
    let Some(view) = store.current_product_view() else {
        return;
    };
    if store
        .current_product_cut_generation(&view.realm_id)
        .is_none()
    {
        return;
    }
    for message in messages {
        if message.redacted || message.realm_id != view.realm_id {
            continue;
        }
        let Some(target) = message
            .protocol_message_id
            .as_deref()
            .and_then(|id| arkret_sdk::MessageId::new(id).ok())
        else {
            continue;
        };
        let Some(scope) = message
            .protocol_content
            .as_ref()
            .map(|content| &content.scope)
            .or(message.local_scope.as_ref())
        else {
            continue;
        };
        let Ok(Some(entries)) = view.message_reactions(&target, scope) else {
            continue;
        };
        for entry in entries {
            push_reaction_member(
                &mut message.reactions,
                &entry.key,
                &entry.actor_id.to_string(),
            );
        }
        sort_reactions(&mut message.reactions);
    }
}

pub(super) fn message_revision_target_ref_from_candidates(candidates: &[&Value]) -> Option<String> {
    candidates
        .iter()
        .find(|candidate| message_kind_is_revise(candidate))
        .and_then(|_| {
            candidates.iter().find_map(|candidate| {
                value_string_at(
                    candidate,
                    &["target_ref", "target_event_id", "message_id", "revision_of"],
                )
            })
        })
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && (value.starts_with("ak:event:") || value.starts_with("ak:message:"))
        })
        .map(ToOwned::to_owned)
}

pub(super) fn message_ref_equivalents(value: &str) -> [String; 2] {
    let trimmed = value.trim();
    let alternate = if let Ok(event_id) = arkret_sdk::EventId::new(trimmed.to_owned()) {
        arkret_sdk::MessageId::from_event_id(&event_id).to_string()
    } else if let Ok(message_id) = arkret_sdk::MessageId::new(trimmed.to_owned()) {
        message_id.event_id().to_string()
    } else {
        trimmed.to_owned()
    };
    [trimmed.to_owned(), alternate]
}

pub(super) fn message_matches_target_ref(message: &ChatMessage, target_ref: &str) -> bool {
    let refs = message_ref_equivalents(target_ref);
    refs.iter().any(|candidate| {
        candidate == &message.id
            || message
                .protocol_message_id
                .as_deref()
                .is_some_and(|message_id| candidate == message_id)
    })
}

pub(super) fn append_revision_body(message: &mut ChatMessage, body: String) {
    if body.is_empty() || body == message.body {
        return;
    }
    if message.revisions.last().is_none_or(|last| last != &body)
        && !message.revisions.iter().any(|existing| existing == &body)
    {
        message.revisions.push(body);
    }
}

pub(super) fn fold_revision_message_into(message: &mut ChatMessage, revision: ChatMessage) {
    let revision_created_at = revision.created_at;
    if revision.redacted {
        message.redacted = true;
        message.body.clear();
        message.content_format = None;
        message.reactions.clear();
        message.mentions.clear();
        message.crypto_state = MessageCryptoState::Plaintext;
    } else {
        let previous = std::mem::replace(&mut message.body, revision.body);
        message.content_format = revision.content_format;
        message.protocol_content = revision.protocol_content;
        append_revision_body(message, previous);
    }
    message.edited = true;
    message.timestamp = revision.timestamp;
    message.pending = revision.pending;
    message.failed = revision.failed;
    message.error = revision.error;
    message.crypto_state = revision.crypto_state;
    if revision_created_at.is_some() {
        message.created_at = revision_created_at;
    }
}

pub(super) fn message_created_at_from_candidates(
    candidates: &[&Value],
) -> Option<arkret_canonical::Timestamp> {
    first_string_in_candidates(candidates, &["created_at"])
        .and_then(|created_at| created_at.parse::<arkret_canonical::Timestamp>().ok())
        .map(|timestamp| timestamp)
}

pub(super) fn message_protocol_message_id_from_candidates(candidates: &[&Value]) -> Option<String> {
    if let Some(message_id) = candidates
        .iter()
        .filter(|candidate| message_kind_is_create(candidate))
        .find_map(|candidate| value_string_at(candidate, &["event_id", "id"]))
        .and_then(|event_id| arkret_sdk::EventId::new(event_id.to_owned()).ok())
        .map(|event_id| arkret_sdk::MessageId::from_event_id(&event_id))
    {
        return Some(message_id.as_str().to_owned());
    }
    if let Some(message_id) = candidates
        .iter()
        .filter(|candidate| message_kind_is_revise(candidate))
        .find_map(|candidate| {
            candidate
                .get("payload")
                .filter(|payload| payload.is_object())
                .and_then(|payload| value_string_at(payload, &["message_id"]))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(message_id.to_owned());
    }
    candidates
        .iter()
        .rev()
        .find_map(|candidate| value_string_at(candidate, &["message_id"]))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(super) fn message_protocol_ids_match(left: &ChatMessage, right: &ChatMessage) -> bool {
    let Some(left_id) = left
        .protocol_message_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    right
        .protocol_message_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|right_id| right_id == left_id)
}

pub(super) fn carry_create_metadata(target: &mut ChatMessage, source: &ChatMessage) {
    if target.reply_to.is_none() {
        target.reply_to = source.reply_to.clone();
    }
    if target.protocol_message_id.is_none() {
        target.protocol_message_id = source.protocol_message_id.clone();
    }
    if target.revision_source.is_none() {
        target.revision_source = source.revision_source.clone();
    }
}

pub(super) fn merge_reactions_into(target: &mut ChatMessage, source: &ChatMessage) {
    if target.redacted {
        return;
    }
    for (key, senders) in &source.reactions {
        for sender in senders {
            push_reaction_member(&mut target.reactions, key, sender);
        }
    }
    sort_reactions(&mut target.reactions);
}

/// Canonical duplicate-`create` merge for a matched pair of chat messages.
///
/// Single source of truth for folding a re-projected or late-arriving
/// `create`/tombstone into the copy already rendered. Both projection paths
/// call it: `push_or_merge_create_message` (event-list projection, matched by
/// protocol message id) and `strands::merge_chat_messages` (list-vs-list
/// merge, matched by event id or protocol id). The former
/// `strands::replace_chat_message_preserving_local_metadata` twin was folded
/// in here; its extra `created_at` carry-forward is preserved below.
///
/// Newer-vs-same is decided by `is_newer_or_same_lifecycle_version_than`
/// (`>=` on the same-version id tie-break), so an incoming message at the same
/// lifecycle version replaces the row while carrying existing local metadata
/// forward.
pub(crate) fn merge_duplicate_create_message(
    existing: &mut ChatMessage,
    mut incoming: ChatMessage,
) {
    let incoming_is_settled = !incoming.pending && !incoming.failed;
    if existing.redacted && !incoming.redacted {
        carry_create_metadata(existing, &incoming);
        append_revision_body(existing, incoming.body);
        return;
    }
    let incoming_is_strictly_newer =
        match (incoming.created_at.as_ref(), existing.created_at.as_ref()) {
            (Some(incoming_at), Some(existing_at)) => incoming_at > existing_at,
            (Some(_), None) => true,
            _ => false,
        };
    let existing_has_newer_local_revisions = !incoming_is_strictly_newer
        && existing.edited
        && existing.revisions.len() > incoming.revisions.len();
    if incoming.redacted
        || (incoming.is_newer_or_same_lifecycle_version_than(existing)
            && !existing_has_newer_local_revisions)
    {
        carry_create_metadata(&mut incoming, existing);
        // An echo / re-projection that could not recover the plaintext
        // (author sidecar not yet visible, group key not yet available)
        // arrives with an empty body. Never blank out a body the local copy
        // already rendered; only a redaction tombstone (handled above) may
        // remove content. Restoring before `append_revision_body` keeps the
        // carried body out of the edit history.
        if incoming.body.is_empty() && !existing.body.is_empty() {
            incoming.body = existing.body.clone();
            incoming.content_format = existing.content_format;
            // A duplicate projection can temporarily lack the decrypt context.
            // Retain the resolved state only for the exact same content source;
            // a different revision or unresolved producer still needs its gate.
            if incoming.crypto_state.is_pending()
                && existing.crypto_state == MessageCryptoState::Plaintext
                && incoming.id == existing.id
                && incoming.revision_source == existing.revision_source
                && incoming.realm_id == existing.realm_id
                && incoming.strand_id == existing.strand_id
                && incoming.actor_id == existing.actor_id
                && incoming.executed_by == existing.executed_by
            {
                incoming.crypto_state = MessageCryptoState::Plaintext;
                incoming.protocol_content = existing.protocol_content.clone();
            }
        }
        // Carry forward locally-tracked edit metadata. The sync projection
        // rebuilds a message from its events but does not surface the
        // per-message revision count, so a re-projection would otherwise wipe
        // the write-status counter the moment a sync tick lands between two
        // edits. Preserve the existing `edited` flag and revision history (the
        // body still updates to the incoming/revised content) so the numeric
        // counter is stable across re-projections.
        if !incoming.edited && existing.edited {
            incoming.edited = true;
        }
        if incoming.revisions.is_empty() && !existing.revisions.is_empty() {
            incoming.revisions = std::mem::take(&mut existing.revisions);
        }
        append_revision_body(&mut incoming, existing.body.clone());
        if incoming.created_at.is_none() {
            incoming.created_at = existing.created_at;
        }
        merge_reactions_into(&mut incoming, existing);
        *existing = incoming;
    } else {
        carry_create_metadata(existing, &incoming);
        if incoming_is_settled {
            existing.pending = false;
            existing.failed = false;
            existing.error = None;
        }
        if incoming.edited {
            existing.edited = true;
        }
        if existing.created_at.is_none() {
            existing.created_at = incoming.created_at;
        }
        merge_reactions_into(existing, &incoming);
        for revision in incoming.revisions {
            append_revision_body(existing, revision);
        }
        append_revision_body(existing, incoming.body);
    }
}

pub(super) fn push_or_merge_create_message(messages: &mut Vec<ChatMessage>, message: ChatMessage) {
    if let Some(index) = messages
        .iter()
        .position(|existing| message_protocol_ids_match(existing, &message))
    {
        merge_duplicate_create_message(&mut messages[index], message);
    } else {
        messages.push(message);
    }
}

pub(super) fn chat_messages_from_event_list_with_sidecar(
    realm_id: &str,
    events: &[Value],
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    fold_event_list_into_chat_messages(Vec::new(), realm_id, events, state_store, decrypt_identity)
}

pub(super) fn canonical_message_revision_target(target_ref: &str) -> String {
    let [direct, alternate] = message_ref_equivalents(target_ref);
    if direct.starts_with("ak:message:") {
        direct
    } else {
        alternate
    }
}

pub(super) fn revision_event_id(revision: &ChatMessage) -> Option<arkret_sdk::EventId> {
    arkret_sdk::EventId::new(revision.id.clone()).ok()
}

/// Apply a message's accepted revisions to its row.
///
/// A message revision is one typed target updated in Commit order
/// (`authz/event-auth-state-resolution.md` section 6), so the last accepted
/// revision this client folded is the displayed value. Earlier revisions are
/// still applied first, so fields only the older revision wrote survive, and
/// they are never presented as a second current value.
pub(super) fn fold_revision_group(
    messages: &mut [ChatMessage],
    target_ref: &str,
    revisions: Vec<ChatMessage>,
) -> bool {
    let Some(winner_id) = revisions.last().and_then(revision_event_id) else {
        return false;
    };
    let Some(index) = messages
        .iter()
        .position(|message| message_matches_target_ref(message, target_ref))
    else {
        return false;
    };
    for revision in revisions {
        fold_revision_message_into(&mut messages[index], revision);
    }
    messages[index].revision_source = Some(winner_id.event_digest());
    true
}

/// Ordinary chat projection only consumes a self-consistent Event whose signed
/// scope is this Realm. A native Sidecar Event may name
/// the same source Strand in its payload, but that does not authorize an echo
/// into the shared timeline. Missing proof/scope stays out of this fold.
/// Unresolved producer evidence remains explicitly flagged by the renderer;
/// it never becomes verified sender authority or reaction membership.
pub(super) fn ordinary_chat_event_proof(
    realm_id: &str,
    event: &Value,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Option<ChatProofVerdict> {
    let envelope = message_candidates(event).into_iter().find(|candidate| {
        candidate
            .get("producer_proof")
            .and_then(Value::as_object)
            .is_some()
            && candidate
                .get("actor_id")
                .and_then(actor_principal_from_value)
                .is_some_and(|actor| !actor.trim().is_empty())
    })?;
    let arkret_sdk::ScopeRef::Realm {
        realm_id: signed_realm_id,
    } = serde_json::from_value::<arkret_sdk::ScopeRef>(envelope.get("scope_ref")?.clone()).ok()?
    else {
        return None;
    };
    if (!realm_id.is_empty() && realm_id != signed_realm_id.as_str())
        || state_store.is_some_and(|store| {
            store.with_unoverlaid_account_fields(|state| {
                state
                    .verified_sidecar_current
                    .contains_key(signed_realm_id.as_str())
            })
        })
    {
        return None;
    }
    let proof = verify_chat_envelope_proof_for_realm(
        signed_realm_id.as_str(),
        event,
        state_store,
        decrypt_identity,
    );
    matches!(
        proof,
        ChatProofVerdict::Verified | ChatProofVerdict::Unresolved
    )
    .then_some(proof)
}

/// An unverified tombstone cannot be rendered as an attributed row. Its only
/// safe local effect is to suppress an exact already-visible target, never to
/// replace content or assert a new revision.
pub(super) fn unverified_tombstone_suppression_target(
    expected_realm_id: &str,
    event: &Value,
) -> Option<(String, String)> {
    let candidates = message_candidates(event);
    if !message_is_redaction_tombstone(&candidates) {
        return None;
    }
    let realm_id = event
        .get("realm_id")
        .and_then(Value::as_str)
        .or_else(|| first_string_in_candidates(&candidates, &["realm_id"]))?;
    arkret_sdk::RealmId::new(realm_id.to_owned()).ok()?;
    if !expected_realm_id.is_empty() && expected_realm_id != realm_id {
        return None;
    }
    // A local redaction replacement can retain the original event_id while
    // carrying a distinct protocol message_id. That explicit typed target
    // must win over the create-id derivation or the old body remains visible.
    let target = candidates
        .iter()
        .find_map(|candidate| candidate.get("message_id").and_then(Value::as_str))
        .or_else(|| {
            event
                .pointer("/unsigned/local_target_ref")
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned)
        .or_else(|| message_protocol_message_id_from_candidates(&candidates))?;
    let target = arkret_sdk::MessageId::new(target).ok()?;
    Some((realm_id.to_owned(), target.to_string()))
}
