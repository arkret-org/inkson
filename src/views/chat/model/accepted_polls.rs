//! Client-only poll folding from immutable authority-verified Message sources.
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::events_payloads::PollContentBlock;
use arkret_models_collaboration::events_payloads::message::{
    MessageCreatePayload, MessageRedactPayload, MessageRevisePayload,
};
use arkret_models_collaboration::events_payloads::moderation::{
    ModerationDecisionLiftPayload, ModerationDecisionPayload,
};
use arkret_models_collaboration::events_payloads::poll::{PollClosePayload, PollClosePlaintext};
use arkret_models_collaboration::poll::{PollPartition, PollResponseSet, VerifiedPollVote};

use super::*;
use crate::state::VerifiedPollInput;

struct PollMessage<'a> {
    original: &'a VerifiedPollInput,
    revisions: Vec<(&'a VerifiedPollInput, PollContentBlock)>,
    strand_id: arkret_sdk::StrandId,
    block: Option<PollContentBlock>,
    original_unresolved: bool,
    unresolved: bool,
    redacted: bool,
}

/// A local plaintext cache is usable only for this account's own exact accepted
/// Message. Other senders always pass the original-Event AEAD receive path.
fn content_block(
    input: &VerifiedPollInput,
    store: &LocalStateStore,
    identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
    content: Option<arkret_sdk::ContentBlock>,
    encrypted: Option<arkret_sdk::EncryptedEnvelope>,
) -> std::result::Result<Option<PollContentBlock>, ()> {
    let event = &input.event;
    let original = serde_json::to_value(event).map_err(|_| ())?;
    if verify_chat_envelope_proof_for_realm(
        event.scope_ref.effective_scope_key().map_err(|_| ())?,
        &original,
        Some(store),
        identity,
    ) != ChatProofVerdict::Verified
    {
        return Err(());
    }
    let value = if let Some(content) = content {
        serde_json::to_value(content).map_err(|_| ())?
    } else if let Some(encrypted) = encrypted {
        let (authority, _, device) = identity.ok_or(())?;
        let sender = verified_chat_sender_domain_for_realm(
            event.scope_ref.effective_scope_key().map_err(|_| ())?,
            &original,
            Some(store),
            identity,
        )
        .ok_or(())?;
        if let Some(decrypted) = super::events::decrypt_chat_encrypted_content_value(
            store,
            event.scope_ref.effective_scope_key().map_err(|_| ())?,
            authority,
            device,
            event,
            &serde_json::to_value(encrypted).map_err(|_| ())?,
            Some(&sender),
        ) {
            decrypted
        } else if event.actor_id.as_account_id() == Some(authority) {
            let message_id = match event.kind {
                arkret_sdk::EventKind::MessageCreate => {
                    arkret_sdk::MessageId::from_event_id(&event.event_id)
                }
                _ => return Err(()),
            };
            let payload: MessageCreatePayload =
                serde_json::from_value(serde_json::to_value(&event.payload).map_err(|_| ())?)
                    .map_err(|_| ())?;
            let plaintext = store
                .private_plaintext_for(
                    event.scope_ref.effective_scope_key().map_err(|_| ())?,
                    payload.strand_id.as_ref().ok_or(())?.as_str(),
                    &format!("message-content:{message_id}"),
                )
                .ok_or(())?;
            serde_json::from_str(&plaintext).map_err(|_| ())?
        } else {
            return Err(());
        }
    } else {
        return Ok(None);
    };
    // ContentBlock is the registered polymorphic boundary, immediately decoded
    // into the SDK's closed poll union before any business interpretation.
    match serde_json::from_value::<PollContentBlock>(value) {
        Ok(block) if block.validate().is_ok() => Ok(Some(block)),
        _ => Ok(None),
    }
}

pub(super) fn verified_poll_cards(
    realm: &arkret_sdk::RealmId,
    visible_events: &[Value],
    store: &LocalStateStore,
    identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
    inputs: &[VerifiedPollInput],
) -> Vec<crate::messaging::polls::PollCard> {
    let mut ordered = inputs
        .iter()
        .filter(|input| input.event.realm_id().as_ref() == Some(realm))
        .collect::<Vec<_>>();
    ordered.sort_by_key(|input| {
        (
            &input.accepted_ref.stream_ref,
            input.accepted_ref.stream_position,
        )
    });
    let mut messages = BTreeMap::<arkret_sdk::MessageId, PollMessage<'_>>::new();
    let mut unknown = Vec::new();
    let mut closes = Vec::new();
    let mut quarantine = BTreeMap::new();
    let mut lifted = BTreeSet::new();
    for input in ordered {
        let event = &input.event;
        let Some(realm_id) = event.realm_id() else {
            continue;
        };
        if event.scope_ref
            != (arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            })
            || input.accepted_ref.stream_ref
                != (arkret_sdk::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                })
        {
            continue;
        }
        match event.kind {
            arkret_sdk::EventKind::MessageCreate => {
                let Ok(payload) = serde_json::from_value::<MessageCreatePayload>(
                    serde_json::json!(&event.payload),
                ) else {
                    continue;
                };
                let block = content_block(
                    input,
                    store,
                    identity,
                    payload.content,
                    payload.encrypted_content,
                );
                if block.is_err() {
                    unknown.push(input.accepted_ref.clone());
                }
                messages.insert(
                    arkret_sdk::MessageId::from_event_id(&event.event_id),
                    PollMessage {
                        original: input,
                        revisions: Vec::new(),
                        strand_id: match payload.strand_id {
                            Some(id) => id,
                            None => continue,
                        },
                        original_unresolved: block.is_err(),
                        unresolved: block.is_err(),
                        block: block.ok().flatten(),
                        redacted: false,
                    },
                );
            }
            arkret_sdk::EventKind::MessageRevise => {
                let Ok(payload) = serde_json::from_value::<MessageRevisePayload>(
                    serde_json::json!(&event.payload),
                ) else {
                    continue;
                };
                let Some(current) = messages.get_mut(&payload.message_id) else {
                    unknown.push(input.accepted_ref.clone());
                    continue;
                };
                if current.redacted
                    || current.original_unresolved
                    || current.original.event.actor_id != event.actor_id
                    || !matches!(&current.block, Some(PollContentBlock::Response(_)))
                    || (payload.content.is_none() && payload.encrypted_content.is_none())
                {
                    continue;
                }
                let block = content_block(
                    input,
                    store,
                    identity,
                    payload.content,
                    payload.encrypted_content,
                );
                // The original Message fixes the response class, actor and poll.
                // An unresolved revision makes the tally provisional. Only a
                // valid same-poll response may replace the last eligible one.
                let next = match block {
                    Err(()) => {
                        unknown.push(input.accepted_ref.clone());
                        continue;
                    }
                    Ok(None) => continue,
                    Ok(Some(block)) => block,
                };
                if let (
                    Some(PollContentBlock::Response(previous)),
                    PollContentBlock::Response(revision),
                ) = (&current.block, &next)
                    && current.original.event.scope_ref == event.scope_ref
                    && previous.poll_response.poll_ref == revision.poll_response.poll_ref
                {
                    current.revisions.push((input, next));
                }
            }
            arkret_sdk::EventKind::MessageRedact => {
                let Ok(payload) = serde_json::from_value::<MessageRedactPayload>(
                    serde_json::json!(&event.payload),
                ) else {
                    continue;
                };
                let original = serde_json::to_value(event).ok();
                if original.as_ref().is_none_or(|original| {
                    verify_chat_envelope_proof_for_realm(
                        realm.as_str(),
                        original,
                        Some(store),
                        identity,
                    ) != ChatProofVerdict::Verified
                }) {
                    unknown.push(input.accepted_ref.clone());
                    if let Some(current) = messages.get_mut(&payload.message_id) {
                        current.unresolved = true;
                        current.block = None;
                    }
                    continue;
                }
                if let Some(current) = messages.get_mut(&payload.message_id) {
                    current.redacted = true;
                    current.block = None;
                }
            }
            arkret_sdk::EventKind::PollClose => {
                let Ok(original) = serde_json::to_value(event) else {
                    continue;
                };
                match verify_chat_envelope_proof_for_realm(
                    realm.as_str(),
                    &original,
                    Some(store),
                    identity,
                ) {
                    ChatProofVerdict::Verified => {}
                    ChatProofVerdict::Unresolved => {
                        unknown.push(input.accepted_ref.clone());
                        continue;
                    }
                    _ => continue,
                }
                let Ok(payload) =
                    serde_json::from_value::<PollClosePayload>(serde_json::json!(&event.payload))
                else {
                    continue;
                };
                if payload.validate().is_err() {
                    continue;
                }
                match payload {
                    PollClosePayload::Plaintext {
                        strand_id,
                        poll_ref,
                    } => {
                        closes.push((input, strand_id, poll_ref));
                    }
                    PollClosePayload::Encrypted {
                        strand_id,
                        encrypted_content,
                    } => {
                        let decrypted = identity.and_then(|(account, _, device)| {
                            let sender = verified_chat_sender_domain_for_realm(
                                realm.as_str(),
                                &original,
                                Some(store),
                                identity,
                            )?;
                            super::events::decrypt_verified_chat_content(
                                store,
                                realm.as_str(),
                                account,
                                device,
                                event,
                                &encrypted_content,
                                Some(&sender),
                            )
                        });
                        let Some(plaintext) = decrypted else {
                            unknown.push(input.accepted_ref.clone());
                            continue;
                        };
                        if let Ok(plaintext) =
                            serde_json::from_slice::<PollClosePlaintext>(&plaintext)
                        {
                            closes.push((input, strand_id, plaintext.poll_ref));
                        }
                    }
                }
            }
            arkret_sdk::EventKind::ModerationDecision => {
                if let Ok(payload) = serde_json::from_value::<ModerationDecisionPayload>(
                    serde_json::json!(&event.payload),
                ) && payload.decision == "quarantine"
                {
                    quarantine.insert(event.event_id.clone(), payload);
                }
            }
            arkret_sdk::EventKind::ModerationDecisionLift => {
                if let Ok(payload) = serde_json::from_value::<ModerationDecisionLiftPayload>(
                    serde_json::json!(&event.payload),
                ) && payload
                    .effective_at
                    .is_none_or(|at| at <= crate::clock::now_utc_millis())
                {
                    lifted.insert(payload.decision_ref);
                }
            }
            _ => {}
        }
    }
    let now = crate::clock::now_utc_millis();
    let quarantined = quarantine
        .into_iter()
        .filter(|(id, payload)| {
            !lifted.contains(id)
                && payload.effective_at.is_none_or(|at| at <= now)
                && payload.expires_at.is_none_or(|at| at > now)
        })
        .map(|(_, payload)| payload.target_ref)
        .collect::<BTreeSet<_>>();
    let mut manual_cutoffs = BTreeMap::new();
    for (close, strand_id, poll_ref) in closes {
        // Each fold starts from the retained accepted inputs. Missing or still
        // encrypted targets can acquire their cutoff when their original resolves.
        if let Some(poll) = messages.get(&poll_ref)
            && matches!(&poll.block, Some(PollContentBlock::Definition(_)))
            && !quarantined.contains(close.event.event_id.as_str())
            && close.event.actor_id == poll.original.event.actor_id
            && close.accepted_ref.stream_ref == poll.original.accepted_ref.stream_ref
            && close.accepted_ref.stream_position > poll.original.accepted_ref.stream_position
            && strand_id == poll.strand_id
        {
            // The inputs were sorted by accepting stream position.
            manual_cutoffs
                .entry(poll_ref)
                .or_insert(close.accepted_ref.stream_position);
        }
    }
    let mut cutoffs = BTreeMap::new();
    for (poll_ref, poll) in &messages {
        let Some(PollContentBlock::Definition(definition)) = &poll.block else {
            continue;
        };
        let auto_cutoff = definition.poll.closes_at.and_then(|closes_at| {
            store.first_stream_commit_after_timestamp(
                &poll.original.accepted_ref.stream_ref,
                poll.original.accepted_ref.stream_position,
                closes_at,
            )
        });
        let effective = match (manual_cutoffs.get(poll_ref).copied(), auto_cutoff) {
            (Some(manual), Some(auto)) => Some(manual.min(auto)),
            (manual, auto) => manual.or(auto),
        };
        if let Some(cutoff) = effective {
            cutoffs.insert(poll_ref.clone(), cutoff);
        }
    }
    let visible = visible_events
        .iter()
        .flat_map(|event| message_candidates(event))
        .filter_map(|value| {
            value
                .get("event_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut cards = Vec::new();
    let mut indexes = BTreeMap::new();
    for (message_id, message) in &messages {
        let Some(PollContentBlock::Definition(definition)) = &message.block else {
            continue;
        };
        if message.redacted || !visible.contains(message.original.event.event_id.as_str()) {
            continue;
        }
        let mut card = crate::messaging::polls::PollCard::from_definition(
            message.original.event.event_id.to_string(),
            message_id,
            definition,
        );
        card.verified_scope = Some(message.original.event.scope_ref.clone());
        card.creator = Some(message.original.event.actor_id.clone());
        card.strand_id = Some(message.strand_id.clone());
        let cutoff = cutoffs.get(message_id).copied();
        let prefix_verified = match cutoff {
            Some(cutoff_pos) => store.verified_commit_partition_complete_through(
                &message.original.accepted_ref.stream_ref,
                message.original.accepted_ref.stream_position,
                cutoff_pos,
            ),
            None => store.verified_poll_partition_complete(
                &message.original.accepted_ref.stream_ref,
                message.original.accepted_ref.stream_position,
            ),
        };
        card.provisional = message.unresolved
            || !prefix_verified
            || unknown.iter().any(|source| {
                source.stream_ref == message.original.accepted_ref.stream_ref
                    && source.stream_position >= message.original.accepted_ref.stream_position
                    && cutoff.is_none_or(|cutoff_pos| source.stream_position < cutoff_pos)
            });
        card.closed = !card.provisional && cutoff.is_some();
        card.time_expired_awaiting_commit = !card.provisional
            && !card.closed
            && definition
                .poll
                .closes_at
                .is_some_and(|closes_at| now > closes_at);
        indexes.insert(message_id.clone(), cards.len());
        cards.push(card);
    }
    let mut responses = messages
        .values()
        .filter(|message| !message.redacted && !message.unresolved)
        .filter_map(|message| {
            let Some(PollContentBlock::Response(response)) = &message.block else {
                return None;
            };
            let index = *indexes.get(&response.poll_response.poll_ref)?;
            let card = &cards[index];
            let answers = card
                .options
                .iter()
                .map(|option| option.id.clone())
                .collect();
            // Determine eligibility before choosing the latest revision. A
            // late or quarantined edit cannot erase the last eligible vote.
            let latest = message.revisions.iter().rev().find_map(|(source, block)| {
                let PollContentBlock::Response(candidate) = block else {
                    return None;
                };
                if cutoffs
                    .get(&candidate.poll_response.poll_ref)
                    .is_some_and(|cutoff| source.accepted_ref.stream_position >= *cutoff)
                    || quarantined.contains(source.event.event_id.as_str())
                    || arkret_models_collaboration::poll::validate_poll_selections(
                        &candidate.poll_response.selections,
                        &answers,
                        card.max_selection_count as usize,
                    )
                    .is_err()
                {
                    return None;
                }
                Some((*source, candidate))
            });
            let (source, response) = latest.unwrap_or((message.original, response));
            Some((message, source, response))
        })
        .collect::<Vec<_>>();
    responses.sort_by_key(|(_, body_source, _)| {
        (
            &body_source.accepted_ref.stream_ref,
            body_source.accepted_ref.stream_position,
        )
    });
    let mut reduced = PollResponseSet::default();
    let mut accepted = BTreeMap::new();
    for (message, body_source, response) in responses {
        let Some(index) = indexes.get(&response.poll_response.poll_ref).copied() else {
            continue;
        };
        let Some(poll) = messages.get(&response.poll_response.poll_ref) else {
            continue;
        };
        if poll.original.accepted_ref.stream_position
            >= message.original.accepted_ref.stream_position
            || poll.original.event.scope_ref != message.original.event.scope_ref
            || poll.strand_id != message.strand_id
            || quarantined.contains(message.original.event.event_id.as_str())
            || quarantined.contains(body_source.event.event_id.as_str())
            || cutoffs
                .get(&response.poll_response.poll_ref)
                .is_some_and(|cutoff| body_source.accepted_ref.stream_position >= *cutoff)
        {
            continue;
        }
        let partition = PollPartition {
            realm_id: match message.original.event.realm_id() {
                Some(id) => id,
                None => continue,
            },
            stream_ref: body_source.accepted_ref.stream_ref.clone(),
            poll_ref: response.poll_response.poll_ref.clone(),
            poll_event_ref: poll.original.event.event_id.clone(),
            actor_id: message.original.event.actor_id.clone(),
        };
        let heads = if body_source.event.kind == arkret_sdk::EventKind::MessageCreate {
            serde_json::from_value::<MessageCreatePayload>(serde_json::json!(
                &body_source.event.payload
            ))
            .map(|payload| payload.poll_response_heads)
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let answers = cards[index]
            .options
            .iter()
            .map(|option| option.id.clone())
            .collect();
        let source = body_source.accepted_ref.clone();
        let Ok(vote) = VerifiedPollVote::new(
            partition.clone(),
            source.clone(),
            &response.poll_response.selections,
            &answers,
            cards[index].max_selection_count as usize,
            heads,
            |id| accepted.get(id).cloned(),
        ) else {
            continue;
        };
        if reduced.insert(vote).is_err() {
            cards[index].provisional = true;
            continue;
        }
        accepted.insert(source.event_id.clone(), (partition.clone(), source.clone()));
        // A revision retains the response Message's original identity for any
        // later plaintext declaration referring to that accepted response.
        accepted
            .entry(message.original.event.event_id.clone())
            .or_insert((partition, message.original.accepted_ref.clone()));
    }
    for (partition, projection) in reduced.project(true) {
        let Some(index) = indexes.get(&partition.poll_ref).copied() else {
            continue;
        };
        if let Some(winner) = projection.winner {
            cards[index].response_heads.insert(
                partition.actor_id.clone(),
                arkret_sdk::PollResponseHead {
                    poll_event_ref: partition.poll_event_ref,
                    response_event_ref: winner.event_id,
                },
            );
        }
        let card = &mut cards[index];
        for (option, voters) in card.options.iter().zip(card.votes.iter_mut()) {
            if projection.selections.contains(&option.id) {
                voters.push(partition.actor_id.clone());
            }
        }
    }
    cards
}
