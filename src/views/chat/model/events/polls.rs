use super::*;

pub(crate) fn poll_cards_from_events_with_sidecar(
    realm_id: &arkret_sdk::RealmId,
    events: &[Value],
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<crate::messaging::polls::PollCard> {
    let mut cards = Vec::<crate::messaging::polls::PollCard>::new();
    use arkret_models_collaboration::poll::{PollPartition, PollResponseSet, VerifiedPollVote};
    let verified_inputs = state_store
        .map(LocalStateStore::verified_poll_inputs)
        .unwrap_or_default();
    if let Some(store) = state_store
        && !verified_inputs.is_empty()
    {
        return super::super::accepted_polls::verified_poll_cards(
            realm_id,
            events,
            store,
            decrypt_identity,
            &verified_inputs,
        );
    }
    let visible_ids = events
        .iter()
        .flat_map(|event| message_candidates(event).into_iter())
        .filter_map(|candidate| {
            candidate
                .get("event_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect::<std::collections::BTreeSet<_>>();
    // Trusted original Events replace any enriched or altered timeline copy.
    // All retained responses participate, even when the visible timeline window
    // no longer contains the earlier vote.
    let mut source_events = events
        .iter()
        .filter(|event| {
            let candidates = message_candidates(event);
            let id = candidates
                .iter()
                .find_map(|candidate| candidate.get("event_id").and_then(Value::as_str));
            !verified_inputs
                .iter()
                .any(|input| Some(input.event.event_id.as_str()) == id)
        })
        .cloned()
        .collect::<Vec<_>>();
    source_events.extend(
        verified_inputs
            .iter()
            .filter(|input| input.event.realm_id().as_ref() == Some(realm_id))
            .filter_map(|input| serde_json::to_value(&input.event).ok()),
    );
    let mut responses = Vec::<(
        PollPartition,
        arkret_sdk::CommittedEventRef,
        Vec<String>,
        Vec<arkret_sdk::PollResponseHead>,
    )>::new();
    let mut card_scopes = std::collections::BTreeMap::new();
    let mut unresolved_inputs = Vec::new();
    for event in &source_events {
        let candidates = message_candidates(event);
        // v1 poll state accepts only plaintext ContentBlocks visible to admission.
        if candidates
            .iter()
            .any(|candidate| candidate.get("encrypted_content").is_some())
        {
            continue;
        }
        let signed_scope = candidates
            .iter()
            .copied()
            .find(|candidate| {
                candidate.get("actor_id").is_some() && candidate.get("producer_proof").is_some()
            })
            .and_then(|envelope| envelope.get("scope_ref"))
            .and_then(|scope| serde_json::from_value::<arkret_sdk::ScopeRef>(scope.clone()).ok());
        let realm_id = match &signed_scope {
            Some(arkret_sdk::ScopeRef::Realm { realm_id }) => realm_id.as_str(),
            _ => realm_id.as_str(),
        };
        let proof_verdict =
            verify_chat_envelope_proof_for_realm(realm_id, event, state_store, decrypt_identity);
        if proof_verdict == ChatProofVerdict::Rejected {
            if let Ok(original) = serde_json::from_value::<arkret_sdk::Event>(event.clone())
                && let Some(input) = verified_inputs.iter().find(|input| input.event == original)
            {
                unresolved_inputs.push(input.accepted_ref.clone());
            }
            continue;
        }
        let verified_sender_domain = (proof_verdict == ChatProofVerdict::Verified)
            .then(|| {
                verified_chat_sender_domain_for_realm(
                    realm_id,
                    event,
                    state_store,
                    decrypt_identity,
                )
            })
            .flatten();
        let direct_content = poll_content_from_candidates(&candidates).cloned();
        let private_content = direct_content
            .is_none()
            .then(|| poll_content_from_private_sidecar(realm_id, &candidates, state_store))
            .flatten();
        let decrypted_content =
            (direct_content.is_none() && private_content.is_none()).then(|| {
                let message_realm =
                    first_string_in_candidates(&candidates, &["realm_id"]).unwrap_or(realm_id);
                let encrypted_content = candidates.iter().find_map(|candidate| {
                    candidate.get("encrypted_content").or_else(|| {
                        candidate
                            .get("content")
                            .and_then(|content| content.get("encrypted_content"))
                    })
                })?;
                let (store, (authority, _, device_id)) = (state_store?, decrypt_identity?);
                decrypt_chat_encrypted_content_value(
                    store,
                    message_realm,
                    authority,
                    device_id,
                    &candidates.iter().find_map(|candidate| {
                        serde_json::from_value::<arkret_sdk::Event>((*candidate).clone()).ok()
                    })?,
                    encrypted_content,
                    verified_sender_domain.as_deref(),
                )
            });
        let content = direct_content
            .or(private_content)
            .or(decrypted_content.flatten());
        let envelope = candidates.iter().copied().find(|candidate| {
            candidate.get("actor_id").is_some() && candidate.get("producer_proof").is_some()
        });
        let verified_input = envelope
            .and_then(|envelope| envelope.get("event_id"))
            .and_then(Value::as_str)
            .and_then(|id| {
                verified_inputs
                    .iter()
                    .find(|input| input.event.event_id.as_str() == id)
            })
            .filter(|input| {
                envelope
                    .and_then(|envelope| {
                        serde_json::from_value::<arkret_sdk::Event>(envelope.clone()).ok()
                    })
                    .as_ref()
                    == Some(&input.event)
            });
        let identity = (proof_verdict == ChatProofVerdict::Verified)
            .then(|| {
                envelope.and_then(|envelope| {
                    let event_id: arkret_sdk::EventId =
                        serde_json::from_value(envelope.get("event_id")?.clone()).ok()?;
                    let actor_id: arkret_sdk::ActorId =
                        serde_json::from_value(envelope.get("actor_id")?.clone()).ok()?;
                    Some((event_id.event_digest(), actor_id, envelope))
                })
            })
            .flatten();
        let Some(content) = content else {
            if let Some(input) = verified_input {
                unresolved_inputs.push(input.accepted_ref.clone());
            }
            continue;
        };
        let scope = signed_scope.clone().and_then(|scope| match scope {
            arkret_sdk::ScopeRef::Realm { realm_id } => Some(realm_id),
            _ => None,
        });
        let Ok(block) = serde_json::from_value::<
            arkret_models_collaboration::events_payloads::PollContentBlock,
        >(content) else {
            continue;
        };
        if block.validate().is_err() {
            continue;
        }
        let definition = match block {
            arkret_models_collaboration::events_payloads::PollContentBlock::Response(block) => {
                if let (Some((_, actor_id, _)), Some(input)) = (identity, verified_input) {
                    let original_poll = verified_inputs.iter().find(|poll| {
                        arkret_sdk::MessageId::from_event_id(&poll.event.event_id)
                            == block.poll_response.poll_ref
                            && poll.accepted_ref.stream_ref == input.accepted_ref.stream_ref
                            && poll.accepted_ref.stream_position
                                < input.accepted_ref.stream_position
                    });
                    let heads = input
                        .event
                        .payload
                        .get("poll_response_heads")
                        .map(|value| {
                            serde_json::from_value::<Vec<arkret_sdk::PollResponseHead>>(
                                value.clone(),
                            )
                        })
                        .transpose();
                    if let (Some(poll), Ok(heads), Some(realm_id)) =
                        (original_poll, heads, input.event.realm_id())
                    {
                        responses.push((
                            PollPartition {
                                realm_id,
                                stream_ref: input.accepted_ref.stream_ref.clone(),
                                poll_ref: block.poll_response.poll_ref,
                                poll_event_ref: poll.event.event_id.clone(),
                                actor_id,
                            },
                            input.accepted_ref.clone(),
                            block.poll_response.selections,
                            heads.unwrap_or_default(),
                        ));
                    }
                }
                continue;
            }
            arkret_models_collaboration::events_payloads::PollContentBlock::Definition(block) => {
                if verified_input
                    .is_some_and(|input| !visible_ids.contains(input.event.event_id.as_str()))
                {
                    continue;
                }
                block
            }
        };
        let Some(message) =
            chat_message_from_event_with_sidecar(realm_id, event, state_store, decrypt_identity)
        else {
            continue;
        };
        // The card's tally identity is the wire message id (`ak:message:…`,
        // what `poll_response.poll_ref` points at); the event id stays the
        // local render identity.
        let Some(poll_ref) = message
            .protocol_message_id
            .as_ref()
            .and_then(|id| arkret_sdk::MessageId::new(id.clone()).ok())
        else {
            continue;
        };
        let mut card = crate::messaging::polls::PollCard::from_definition(
            message.id.clone(),
            &poll_ref,
            &definition,
        );
        card.provisional = identity.is_none()
            || !verified_input.is_some_and(|input| {
                state_store.is_some_and(|store| {
                    store.verified_poll_partition_complete(
                        &input.accepted_ref.stream_ref,
                        input.accepted_ref.stream_position,
                    )
                })
            });
        if identity.is_some() {
            card.verified_scope = verified_input.map(|input| input.event.scope_ref.clone());
        }
        if identity.is_some()
            && let Some(realm_id) = scope
        {
            card_scopes.insert((realm_id, poll_ref), cards.len());
        }
        cards.push(card);
    }
    // Ascending Commit position is only for resolving signed predecessor
    // declarations. The SDK reducer itself selects max position, not arrival order.
    responses.sort_by(|left, right| {
        (&left.0.stream_ref, left.1.stream_position)
            .cmp(&(&right.0.stream_ref, right.1.stream_position))
    });
    let mut accepted_responses = std::collections::BTreeMap::new();
    let mut reduced = PollResponseSet::default();
    for (partition, accepted_ref, selections, heads) in responses {
        if partition.stream_ref
            != (arkret_sdk::StreamRef::Realm {
                realm_id: partition.realm_id.clone(),
            })
        {
            continue;
        }
        let key = (partition.realm_id.clone(), partition.poll_ref.clone());
        let Some(index) = card_scopes.get(&key).copied() else {
            continue;
        };
        let answers = cards[index]
            .options
            .iter()
            .map(|option| option.id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        let max_selection_count =
            usize::try_from(cards[index].max_selection_count).unwrap_or(usize::MAX);
        let Ok(response) = VerifiedPollVote::new(
            partition.clone(),
            accepted_ref.clone(),
            &selections,
            &answers,
            max_selection_count,
            heads,
            |id| accepted_responses.get(id).cloned(),
        ) else {
            continue;
        };
        if reduced.insert(response).is_err() {
            cards[index].provisional = true;
            continue;
        }
        accepted_responses.insert(accepted_ref.event_id.clone(), (partition, accepted_ref));
    }
    for (partition, projection) in reduced.project(true) {
        if partition.stream_ref
            != (arkret_sdk::StreamRef::Realm {
                realm_id: partition.realm_id.clone(),
            })
        {
            continue;
        }
        let Some(index) = card_scopes
            .get(&(partition.realm_id.clone(), partition.poll_ref.clone()))
            .copied()
        else {
            continue;
        };
        let card = &mut cards[index];
        if let Some(winner) = projection.winner {
            card.response_heads.insert(
                partition.actor_id.clone(),
                arkret_sdk::PollResponseHead {
                    poll_event_ref: partition.poll_event_ref,
                    response_event_ref: winner.event_id,
                },
            );
        }
        for (option, voters) in card.options.iter().zip(card.votes.iter_mut()) {
            if projection.selections.contains(&option.id) {
                voters.push(partition.actor_id.clone());
            }
        }
    }
    for ((realm_id, poll_ref), index) in card_scopes {
        let stream = arkret_sdk::StreamRef::Realm { realm_id };
        if let Some(poll) = verified_inputs
            .iter()
            .find(|input| arkret_sdk::MessageId::from_event_id(&input.event.event_id) == poll_ref)
        {
            cards[index].provisional |= unresolved_inputs.iter().any(|input| {
                input.stream_ref == stream
                    && input.stream_position >= poll.accepted_ref.stream_position
            });
        }
    }
    cards
}

pub(crate) fn shared_message_pins_from_current(
    store: &LocalStateStore,
    realm_id: &str,
    scope: &SharedPinScope,
) -> Option<Vec<SharedMessagePin>> {
    store.current_product_cut_generation(realm_id)?;
    let view = store.current_product_view()?;
    let entries = view.entries_for(realm_id)?;
    let Some(arkret_wire::CurrentState::Value { value, revision, .. }) =
        entries.iter().find(|arkret_wire::CurrentState::Value { selector, .. }| {
            matches!(selector, arkret_wire::CurrentSelector::Pin { pin_scope } if scope.matches_wire(pin_scope))
        })
    else {
        return Some(Vec::new());
    };
    let roster: PinCurrentValue = serde_json::from_value(value.clone()).ok()?;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id).ok()?,
    };
    roster.validate_at(&stream, revision).ok()?;
    Some(
        roster
            .entries()
            .iter()
            .map(|entry| {
                let mut pin =
                    SharedMessagePin::new(scope, entry.target_ref.clone(), entry.rank.clone());
                pin.note_source = entry.note_source.clone();
                pin
            })
            .collect(),
    )
}

pub(crate) fn chat_messages_from_sync_realms_with_sidecar(
    realms: &impl crate::state::account_items::ReadMap<Value>,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    let mut messages = Vec::new();
    for (realm_id, body) in realms.iter() {
        let Some(wire_events) = body
            .get("timeline")
            .and_then(|projection| projection.get("events"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        messages.extend(chat_messages_from_events_with_sidecar(
            realm_id,
            wire_events,
            state_store,
            decrypt_identity,
        ));
    }
    messages
}
