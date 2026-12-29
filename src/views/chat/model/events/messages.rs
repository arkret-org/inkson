use super::*;

pub(super) fn fold_event_list_into_chat_messages(
    mut messages: Vec<ChatMessage>,
    realm_id: &str,
    events: &[Value],
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    let mut ordinary_events = Vec::new();
    let mut ordinary_proofs = Vec::new();
    let mut suppressed_targets = std::collections::BTreeSet::new();
    for event in events {
        if let Some(proof) =
            ordinary_chat_event_proof(realm_id, event, state_store, decrypt_identity)
        {
            ordinary_events.push(event.clone());
            ordinary_proofs.push(proof);
        } else if let Some(target) = unverified_tombstone_suppression_target(realm_id, event) {
            suppressed_targets.insert(target);
        }
    }
    let mut durable_messages = Vec::new();
    let mut pending_revisions = BTreeMap::<String, Vec<ChatMessage>>::new();
    for (event, proof) in ordinary_events.iter().zip(ordinary_proofs) {
        let candidates = message_candidates(event);
        let revision_target_ref = message_revision_target_ref_from_candidates(&candidates);
        let Some(mut message) = chat_message_from_event_with_proof(
            realm_id,
            event,
            state_store,
            decrypt_identity,
            proof,
            None,
        ) else {
            continue;
        };
        if let Some(target_ref) = revision_target_ref {
            if !message.redacted {
                let Some(envelope) = candidates.iter().find(|row| {
                    message_kind_is_revise(row)
                        && row.get("producer_proof").is_some_and(Value::is_object)
                }) else {
                    continue;
                };
                let Ok(revision) = serde_json::from_value::<arkret_sdk::MessageRevisePayload>(
                    envelope["payload"].clone(),
                ) else {
                    continue;
                };
                let context = revision.creation_context;
                if proof != ChatProofVerdict::Verified || revision.message_id.as_str() != target_ref
                {
                    continue;
                }
                message.sender = crate::models::actor_presentation_id(&context.created_by);
                message.actor_id = Some(context.created_by);
                message.strand_id = context.strand_id.to_string();
                message.created_at = Some(context.created_at);
                message.timestamp = context
                    .created_at
                    .utc_datetime()
                    .strftime("%H:%M")
                    .to_string();
                message.edited = true;
            }
            pending_revisions
                .entry(canonical_message_revision_target(&target_ref))
                .or_default()
                .push(message);
            continue;
        }
        push_or_merge_create_message(&mut durable_messages, message);
    }
    pending_revisions.retain(|target_ref, revisions| {
        !fold_revision_group(&mut durable_messages, target_ref, revisions.clone())
    });
    merge_chat_messages(&mut messages, durable_messages);
    for (target_ref, revisions) in pending_revisions {
        if !fold_revision_group(&mut messages, &target_ref, revisions.clone())
            && let Some(mut revision) = revisions.into_iter().last()
        {
            // A verified replacement above the history floor is self-contained.
            // Keep its own Event ID for decryption and the stable Message ID for
            // further edits. Never reconstruct the hidden create's content.
            revision.revision_source = arkret_sdk::EventId::new(revision.id.clone())
                .ok()
                .map(|id| id.event_digest());
            push_or_merge_create_message(&mut messages, revision);
        }
    }
    apply_message_redactions(&mut messages, &ordinary_events);
    apply_current_reactions(&mut messages, state_store);
    // A rejected attempt is retained in the holder audit, but stops producing
    // an error bubble once its explicit retry has a verified settled row in
    // the same signed scope. An unknown or rejected retry cannot hide it.
    for record in &ordinary_events {
        let Some(replacement_ref) = record
            .get("retry_replacement_event_id")
            .and_then(Value::as_str)
        else {
            continue;
        };
        if record.get("write_state").and_then(Value::as_str) != Some("rejected") {
            continue;
        }
        let Some(previous) = record
            .get("event")
            .and_then(|value| serde_json::from_value::<arkret_sdk::Event>(value.clone()).ok())
        else {
            continue;
        };
        let replacement_matches = ordinary_events.iter().any(|candidate| {
            let Ok(replacement) = serde_json::from_value::<arkret_sdk::Event>(
                candidate.get("event").unwrap_or(candidate).clone(),
            ) else {
                return false;
            };
            replacement.event_id.as_str() == replacement_ref
                && replacement.kind == arkret_sdk::EventKind::MessageCreate
                && replacement.actor_id == previous.actor_id
                && replacement.scope_ref == previous.scope_ref
                && replacement.scope_ref == previous.scope_ref
                && replacement.payload.get("strand_id") == previous.payload.get("strand_id")
                && messages.iter().any(|message| {
                    message.matches_id_or_protocol(replacement_ref)
                        && !message.pending
                        && !message.failed
                })
        });
        if replacement_matches {
            messages.retain(|message| {
                !message.failed || !message.matches_id_or_protocol(previous.event_id.as_str())
            });
        }
    }
    messages.retain(|message| {
        let target_ref = message
            .protocol_message_id
            .as_deref()
            .unwrap_or(&message.id);
        !suppressed_targets.contains(&(
            message.realm_id.clone(),
            canonical_message_revision_target(target_ref),
        ))
    });
    messages
}

pub(crate) fn text_from_parts(value: &Value) -> Option<&str> {
    value
        .get("parts")
        .and_then(Value::as_array)
        .and_then(|parts| parts.first())
        .and_then(text_body_from_value)
}

pub(crate) fn text_body_from_value(value: &Value) -> Option<&str> {
    value_string_at(value, &["body", "text", "message", "plain_text"])
        .or_else(|| text_from_parts(value))
        .or_else(|| {
            value
                .get("content")
                .filter(|content| content.is_object())
                .and_then(text_body_from_value)
        })
}

pub(super) fn long_text_marker_from_value(value: &Value) -> Option<String> {
    if value.get("kind").and_then(Value::as_str) == Some(arkret_sdk::CONTENT_KIND_LONG_TEXT) {
        return crate::content::encode_long_text_marker(
            value.get("blob_ref")?.as_str()?,
            value.get("body")?.as_str()?,
            arkret_sdk::ContentBlock::from_value(value.clone())
                .ok()?
                .long_text_media_type()?
                .text_format()
                .as_str(),
        );
    }
    value
        .get("parts")
        .and_then(Value::as_array)
        .and_then(|parts| parts.iter().find_map(long_text_marker_from_value))
        .or_else(|| {
            value
                .get("content")
                .filter(|content| content.is_object())
                .and_then(long_text_marker_from_value)
        })
}

pub(super) fn display_body_from_value(value: &Value) -> Option<String> {
    long_text_marker_from_value(value)
        .or_else(|| text_body_from_value(value).map(ToOwned::to_owned))
}

pub(crate) fn content_format_from_value(value: &Value) -> Option<arkret_sdk::TextFormat> {
    match value.get("kind").and_then(Value::as_str) {
        Some(arkret_sdk::CONTENT_KIND_TEXT) => value
            .get("format")
            .and_then(Value::as_str)
            .and_then(arkret_sdk::TextFormat::parse),
        Some(arkret_sdk::CONTENT_KIND_LONG_TEXT) => {
            arkret_sdk::ContentBlock::from_value(value.clone())
                .ok()?
                .long_text_media_type()
                .map(arkret_sdk::LongTextMediaType::text_format)
        }
        _ => value
            .get("parts")
            .and_then(Value::as_array)
            .and_then(|parts| parts.iter().find_map(content_format_from_value))
            .or_else(|| value.get("content").and_then(content_format_from_value)),
    }
}

pub(in super::super) fn content_from_private_sidecar(
    value: String,
) -> (String, Option<arkret_sdk::TextFormat>) {
    serde_json::from_str::<Value>(&value)
        .ok()
        .filter(|content| {
            content
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.starts_with("ak.content."))
        })
        .and_then(|content| {
            display_body_from_value(&content)
                .map(|body| (body, content_format_from_value(&content)))
        })
        .unwrap_or((value, None))
}

pub(crate) fn text_body_from_message(candidates: &[&Value]) -> Option<String> {
    candidates
        .iter()
        .find_map(|candidate| display_body_from_value(candidate))
}

pub(crate) fn short_message_time(value: Option<&str>) -> String {
    value
        .and_then(|raw| raw.parse::<arkret_canonical::Timestamp>().ok())
        .map(|time| time.utc_datetime().strftime("%H:%M").to_string())
        .or_else(|| value.map(ToOwned::to_owned))
        .unwrap_or_default()
}

pub(crate) fn mentions_from_value(value: &Value) -> Vec<MentionNode> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value::<MentionNode>(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn mentions_from_candidates(candidates: &[&Value]) -> Vec<MentionNode> {
    for candidate in candidates {
        let mut mentions = Vec::new();
        for key in ["mentions", "audience_mentions"] {
            if let Some(value) = candidate.get(key).or_else(|| {
                candidate
                    .get("content")
                    .and_then(|content| content.get(key))
            }) {
                mentions.extend(mentions_from_value(value));
            }
        }
        if !mentions.is_empty() {
            return mentions;
        }
    }
    Vec::new()
}

pub(crate) fn chat_message_from_event(realm_id: &str, event: &Value) -> Option<ChatMessage> {
    chat_message_from_event_with_sidecar(realm_id, event, None, None)
}

pub(crate) fn decrypt_chat_encrypted_content_value(
    state_store: &LocalStateStore,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    original: &arkret_sdk::Event,
    encrypted_content: &Value,
    verified_sender_domain: Option<&[u8]>,
) -> Option<Value> {
    let envelope =
        serde_json::from_value::<arkret_sdk::EncryptedEnvelope>(encrypted_content.clone()).ok()?;
    let plaintext = decrypt_verified_chat_content(
        state_store,
        realm_id,
        authority,
        device_id,
        original,
        &envelope,
        verified_sender_domain,
    )?;
    let block: arkret_sdk::ContentBlock = serde_json::from_slice(&plaintext).ok()?;
    block.validate_media_carrier(true).ok()?;
    block.to_value().ok()
}

/// X9 — build a `ChatMessage` from a synced/projected event, preferring the
/// author's own local plaintext sidecar (`mls_private_plaintext`, keyed by
/// `message:{message_id}`) over the encrypted payload. OpenMLS forbids an
/// author from decrypting their OWN application messages, so for the author's
/// encrypted messages the ciphertext is undecryptable and the projection carries
/// no plaintext body. Without the sidecar, keep the message as a visible
/// crypto-pending row instead of dropping it, so a fresh browser shows "locked"
/// rather than "No messages". The sidecar lookup mirrors kanban's
/// `private_strand_field_text`.
pub(crate) fn chat_message_from_event_with_sidecar(
    realm_id: &str,
    event: &Value,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Option<ChatMessage> {
    let proof =
        verify_chat_envelope_proof_for_realm(realm_id, event, state_store, decrypt_identity);
    chat_message_from_event_with_proof(realm_id, event, state_store, decrypt_identity, proof, None)
}

/// Authenticate and open the unmodified private original under its native
/// stream. Only the final presentation row uses the verified source route.
pub(crate) fn private_exchange_message(
    original: &arkret_sdk::Event,
    projection: &arkret_sdk::SidecarExchangeProjection,
    store: &LocalStateStore,
    owner: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> Option<ChatMessage> {
    let id = projection.realm_id.as_str();
    if original.scope_ref.realm_id() != Some(&projection.realm_id)
        || &projection.controller_account_id != owner
        || !(original.event_id == projection.private_request_event_id
            || projection
                .user_facing_response_event_ids
                .contains(&original.event_id))
    {
        return None;
    }
    let track = projection.source_track_ref.as_ref()?;
    let event = serde_json::to_value(original).ok()?;
    let identity = Some((owner, owner.principal_id.as_str(), device));
    let proof = verify_chat_envelope_proof_for_realm(id, &event, Some(store), identity);
    if proof != ChatProofVerdict::Verified {
        return None;
    }
    let mut row = chat_message_from_event_with_proof(
        id,
        &event,
        Some(store),
        identity,
        proof,
        Some(track.strand_id.as_str()),
    )?;
    row.local_scope = Some(original.scope_ref.clone());
    row.realm_id = track.realm_id.to_string();
    Some(row)
}

/// Reuse only the verdict obtained for these exact immutable bytes within this
/// synchronous fold. No verdict is persisted or shared across security cuts.
pub(super) fn chat_message_from_event_with_proof(
    realm_id: &str,
    event: &Value,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
    mut proof_verdict: ChatProofVerdict,
    display_strand: Option<&str>,
) -> Option<ChatMessage> {
    let candidates = message_candidates(event);
    let is_redaction_tombstone = message_is_redaction_tombstone(&candidates);
    // Receiver proof gate (server-trusted-results.md §2, fail-closed): a
    // producer proof that is not self-consistent MUST NOT enter the
    // conversation view.
    let server_projection_tombstone = is_redaction_tombstone
        && event
            .pointer("/unsigned/projection_only")
            .and_then(Value::as_bool)
            == Some(true);
    if proof_verdict == ChatProofVerdict::Rejected && server_projection_tombstone {
        // Coland may replace an accepted create/revision with a proofless
        // projection-only tombstone. This form can only remove content and is
        // therefore safe to render as unattributed server state; it cannot
        // inject sender-authored plaintext or actions. All non-tombstone
        // attributed rows remain fail-closed above.
        proof_verdict = ChatProofVerdict::Unattributed;
    }
    if proof_verdict == ChatProofVerdict::Rejected {
        return None;
    }
    let verified_sender_domain = (proof_verdict == ChatProofVerdict::Verified)
        .then(|| chat_sender_domain_from_verified_event(event))
        .flatten();
    let effective_scope = candidates
        .iter()
        .find_map(|candidate| {
            candidate
                .get("scope_ref")
                .or_else(|| candidate.get("effective_scope"))
                .cloned()
        })
        .and_then(|scope| serde_json::from_value::<arkret_sdk::ScopeRef>(scope).ok());
    if poll_content_from_candidates(&candidates)
        .and_then(|content| content.get("kind").and_then(Value::as_str))
        .is_some_and(|kind| kind == "ak.content.poll.response")
    {
        return None;
    }
    let message_realm = first_string_in_candidates(&candidates, &["realm_id"]).unwrap_or(realm_id);
    // T7.4: locate the canonical `encrypted_content` envelope (if any) up front
    // so the read path can BOTH surface the decryption state AND attempt a real
    // decrypt-on-read for remote members below.
    let encrypted_content_value = candidates.iter().find_map(|candidate| {
        candidate.get("encrypted_content").cloned().or_else(|| {
            candidate
                .get("content")
                .and_then(|content| content.get("encrypted_content"))
                .cloned()
        })
    });
    let has_encrypted_payload = encrypted_content_value.is_some();
    // Receive-side redaction fold: a redacted message arrives as a tombstone
    // form (same event_id, body stripped). Render the tombstone marker rather
    // than the original body, even on a fresh reload where this is the only
    // copy of the message the receiver ever sees.
    // Author-owned plaintext sidecar: look up the body the author stored on
    // encrypted send, keyed by `message:{message_id}` under the discussion
    // strand. Falls back to the decoded payload body (another member's message
    // we CAN decrypt, or a plaintext message).
    let sidecar_body = if is_redaction_tombstone {
        None
    } else {
        state_store.and_then(|store| {
            let message_id = message_protocol_message_id_from_candidates(&candidates)?;
            // A private echo is displayed on the source card, but the author
            // stored its body under the accepted Event's own Realm and Strand.
            let strand_id = first_string_in_candidates(&candidates, &["strand_id"])?;
            store.private_plaintext_for(message_realm, strand_id, &format!("message:{message_id}"))
        })
    };
    let private_typed_content = sidecar_body
        .as_ref()
        .and_then(|body| serde_json::from_str::<arkret_sdk::ContentBlock>(body).ok());
    let sidecar_content = sidecar_body.map(content_from_private_sidecar);
    let body_from_sidecar = sidecar_content.is_some();
    // P0 decrypt-on-read: a remote member's message carries ciphertext but no
    // author sidecar. Parse the canonical envelope, decrypt with this device's
    // MLS snapshot secret, and extract the Content Block text. Soft-fails to
    // `None` (→ Decrypting/KeyMissing) when the snapshot/secret is unavailable.
    let decrypt_context = if !is_redaction_tombstone && !body_from_sidecar {
        match (
            decrypt_identity,
            state_store,
            encrypted_content_value.as_ref(),
        ) {
            (Some((authority, actor_id, device_id)), Some(store), Some(encrypted)) => {
                Some((store, authority, actor_id, device_id, encrypted))
            }
            _ => None,
        }
    } else {
        None
    };
    let decrypt_was_attempted = decrypt_context.is_some();
    let decrypted_value =
        decrypt_context.and_then(|(store, authority, _, device_id, encrypted)| {
            decrypt_chat_encrypted_content_value(
                store,
                message_realm,
                authority,
                device_id,
                &candidates.iter().find_map(|candidate| {
                    serde_json::from_value::<arkret_sdk::Event>((*candidate).clone()).ok()
                })?,
                encrypted,
                verified_sender_domain.as_deref(),
            )
        });
    let decrypted_content = decrypted_value.as_ref().and_then(|value| {
        display_body_from_value(value).map(|body| (body, content_format_from_value(value)))
    });
    let typed_content = private_typed_content
        .or_else(|| {
            decrypted_value
                .clone()
                .and_then(|value| serde_json::from_value::<arkret_sdk::ContentBlock>(value).ok())
        })
        .or_else(|| {
            (!has_encrypted_payload)
                .then(|| {
                    candidates.iter().find_map(|candidate| {
                        candidate.get("content").cloned().and_then(|v| {
                            serde_json::from_value::<arkret_sdk::ContentBlock>(v).ok()
                        })
                    })
                })
                .flatten()
        });
    if typed_content
        .as_ref()
        .is_some_and(arkret_sdk::ContentBlock::contains_verification)
    {
        return None;
    }
    let body_was_decrypted = decrypted_content.is_some();
    let (body, content_format) = if is_redaction_tombstone {
        (String::new(), None)
    } else {
        match sidecar_content.or(decrypted_content) {
            Some(content) => content,
            None if has_encrypted_payload => (String::new(), None),
            None => (
                text_body_from_message(&candidates)?,
                candidates
                    .iter()
                    .find_map(|candidate| content_format_from_value(candidate)),
            ),
        }
    };
    let explicit_message_kind = candidates
        .iter()
        .any(|candidate| message_kind_is_create(candidate) || message_kind_is_revise(candidate));
    let message_payload_shape =
        first_string_in_candidates(&candidates, &["message_id", "strand_id"]).is_some();
    if !explicit_message_kind && !message_payload_shape {
        return None;
    }
    let event_id = value_string_at(event, &["event_id", "id"])
        .or_else(|| first_string_in_candidates(&candidates, &["event_id", "message_id", "id"]))
        .unwrap_or("event:unknown")
        .to_owned();
    let protocol_message_id = message_protocol_message_id_from_candidates(&candidates);
    let strand_id = display_strand
        .or_else(|| first_string_in_candidates(&candidates, &["strand_id"]))
        .or_else(|| {
            event
                .get("unsigned")
                .and_then(|unsigned| unsigned.get("local_target_ref"))
                .and_then(Value::as_str)
        })
        .filter(|value| value.starts_with("ak:strand:"))
        .unwrap_or("ak:strand:ALH536fxXVv9EDZIoWa7sN1gzbTVJQ02x6AugHURwkvE")
        .to_owned();
    // The accepted Event binds the decryption scope.
    let crypto_state = if proof_verdict == ChatProofVerdict::Unresolved {
        // A non-device producer whose signer evidence is not verified yet is
        // flagged rather than presented as trusted.
        MessageCryptoState::NeedsVerification
    } else if body_from_sidecar || body_was_decrypted {
        // X9: the author's own plaintext was recovered from the local sidecar,
        // OR (P0) a remote member's ciphertext was decrypted-on-read — the body
        // is authoritative and fully resolved, so do not leave it stuck in
        // `Decrypting`.
        MessageCryptoState::Plaintext
    } else if has_encrypted_payload {
        if decrypt_was_attempted {
            MessageCryptoState::KeyMissing
        } else {
            MessageCryptoState::Decrypting
        }
    } else {
        MessageCryptoState::Plaintext
    };
    // Projection summaries do not carry the signed actor and covering Commit
    // needed to decide the authority-ordered keyed set. The verified scan
    // supplies reaction members after message construction.
    let reactions = Vec::new();
    let sender = message_actor_from_candidates(&candidates)?;
    let write_state = event
        .get("write_state")
        .and_then(Value::as_str)
        .or_else(|| event.get("status").and_then(Value::as_str));
    Some(ChatMessage {
        protocol_content: if proof_verdict == ChatProofVerdict::Verified && !is_redaction_tombstone
        {
            effective_scope
                .zip(arkret_sdk::EventId::new(event_id.clone()).ok())
                .zip(typed_content)
                .map(|((scope, source), content)| AuthenticatedMessageContent {
                    external_bridge: candidates
                        .iter()
                        .find(|candidate| {
                            candidate
                                .get("producer_proof")
                                .is_some_and(Value::is_object)
                        })
                        .is_some_and(|envelope| {
                            envelope.get("external_ref").is_some_and(Value::is_object)
                                && envelope.get("applet_id").and_then(Value::as_str).is_some()
                        }),
                    scope,
                    source,
                    content,
                })
        } else {
            None
        },
        local_scope: None,
        realm_id: first_string_in_candidates(&candidates, &["realm_id"])
            .unwrap_or(realm_id)
            .to_owned(),
        id: event_id,
        protocol_message_id,
        actor_id: candidates.iter().find_map(|candidate| {
            candidate
                .get("actor_id")
                .and_then(|value| serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok())
        }),
        sender,
        // §4.10 — act-on-behalf carries a signed envelope-level
        // `executed_by`. When present and distinct from the actor, the
        // renderer shows the "controller via agent" double signature.
        executed_by: candidates.iter().find_map(|candidate| {
            candidate
                .get("executed_by")
                .and_then(|value| serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok())
        }),
        body,
        content_format,
        timestamp: short_message_time(first_string_in_candidates(&candidates, &["created_at"])),
        created_at: message_created_at_from_candidates(&candidates),
        strand_id,
        reply_to: first_string_in_candidates(&candidates, &["reply_to_id"]).map(ToOwned::to_owned),
        reactions,
        redacted: is_redaction_tombstone,
        edited: false,
        revisions: Vec::new(),
        revision_source: None,
        pending: matches!(write_state, Some("queued" | "forwarding" | "unconfirmed")),
        failed: matches!(write_state, Some("rejected" | "failed" | "cancelled")),
        error: event
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned),
        mentions: mentions_from_candidates(&candidates),
        crypto_state,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn private_echo_uses_the_accepted_strand_for_content_and_the_card_for_display() {
    let event_id =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let realm = arkret_sdk::RealmId::from_event_id(&event_id(1));
    let private = arkret_sdk::StrandId::from_event_id(&event_id(2));
    let source = arkret_sdk::StrandId::from_event_id(&event_id(3));
    let id = event_id(4);
    let key = format!("message:{}", arkret_sdk::MessageId::from_event_id(&id));
    let event = serde_json::json!({
        "event_id": id,
        "kind": "ak.message.create",
        "scope_ref": { "kind": "realm", "realm_id": realm },
        "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:principal.example"}},
        "payload": { "strand_id": private, "encrypted_content": true }
    });
    let project = |store: &LocalStateStore| {
        chat_message_from_event_with_proof(
            realm.as_str(),
            &event,
            Some(store),
            None,
            ChatProofVerdict::Verified,
            Some(source.as_str()),
        )
        .unwrap()
    };
    let temp = tempfile::tempdir().unwrap();
    let mut store = LocalStateStore::with_path(temp.path().join("state"));
    store.save_private_plaintext(realm.as_str(), source.as_str(), &key, "wrong strand");
    assert!(project(&store).body.is_empty());
    store.save_private_plaintext(realm.as_str(), private.as_str(), &key, "private body");
    let row = project(&store);
    assert_eq!(row.strand_id, source.as_str());
    assert_eq!(row.body, "private body");
}

pub(crate) fn chat_messages_from_events_with_sidecar(
    realm_id: &str,
    events: &[Value],
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    chat_messages_from_event_list_with_sidecar(realm_id, events, state_store, decrypt_identity)
}

/// Normalize a batch of realm timeline events (from `account.subscribe`
/// `timeline.events[]` / realm `backfill`) into [`RawOperationRecord`]s for the
/// discussion message lifecycle, so the chat feed projects **local-first** from
/// `raw_operations` — exactly like the kanban board does via
/// `kanban_operations_from_events` — instead of refetching + redecrypting the
/// whole realm on every Discussion-tab open.
///
/// Canonical `ak.message.create` events (including server-folded redaction
/// tombstones, which reuse the same kind + `event_id`) are kept.
/// Shared `ak.pin.*` control events are kept in the same discussion log so the
/// history view can retain their original Events. The pinned-message bar reads
/// the effective roster in authorized typed current. Poll responses have their own projection and
/// are deliberately excluded. The FULL event is stored as the record
/// payload so the receiver-proof gate, the `encrypted_content` ciphertext, and
/// the tombstone markers all survive into the local-first render path — the
/// decrypted plaintext is NEVER stored here (it stays in the author sidecar /
/// decrypt-on-read path), preserving the encrypted-send at-rest invariant
/// (chat X10.6).
pub(crate) fn poll_content_from_candidates<'a>(candidates: &[&'a Value]) -> Option<&'a Value> {
    candidates
        .iter()
        .find(|candidate| {
            candidate
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|kind| matches!(kind, "ak.content.poll" | "ak.content.poll.response"))
        })
        .copied()
}

pub(super) fn poll_content_from_private_sidecar(
    realm_id: &str,
    candidates: &[&Value],
    state_store: Option<&LocalStateStore>,
) -> Option<Value> {
    let store = state_store?;
    let message_id = message_protocol_message_id_from_candidates(candidates)?;
    let strand_id = first_string_in_candidates(candidates, &["strand_id"])?;
    let message_realm = first_string_in_candidates(candidates, &["realm_id"]).unwrap_or(realm_id);
    let plaintext = store.private_plaintext_for(
        message_realm,
        strand_id,
        &format!("message-content:{message_id}"),
    )?;
    serde_json::from_str(&plaintext).ok()
}
