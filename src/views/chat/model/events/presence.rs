use super::*;

/// Active typing actors from the decrypted `ak.typing` Signal projection.
///
/// v1 removed the plaintext `ephemeral.events[]` bucket from Realm sync, so
/// this no longer reads a Realm projection body: typing arrives as AEAD
/// plaintext inside a `SignalEnvelope`, and `target_ref` / `typing` live in that
/// plaintext. The envelope's own `expires_at` is the TTL, and it is copied onto
/// each stored body as `expires_at` when the Signal is decrypted.
pub(crate) fn typing_actor_snapshot_from_signals(
    bodies: &[Value],
    strand_id: &str,
    principal_id: &str,
) -> TypingActorSnapshot {
    let mut actors = std::collections::BTreeSet::<String>::new();
    let mut next_expires_at_ms: Option<i64> = None;
    let now = arkret_canonical::Timestamp::now();
    for body in bodies {
        if value_string_at(body, &["kind"]).unwrap_or_default() != "ak.typing" {
            continue;
        }
        if body.get("typing").and_then(Value::as_bool) != Some(true)
            || body.pointer("/target_ref/kind").and_then(Value::as_str) != Some("strand")
            || body
                .pointer("/target_ref/strand_id")
                .and_then(Value::as_str)
                != Some(strand_id)
        {
            continue;
        }
        let Some(expires_at) = value_string_at(body, &["expires_at"])
            .and_then(|value| value.parse::<arkret_canonical::Timestamp>().ok())
            .map(|value| value)
        else {
            continue;
        };
        if expires_at <= now {
            continue;
        }
        let Some(actor) = body.get("actor_id").and_then(signal_actor_identity) else {
            continue;
        };
        if actor != principal_id {
            actors.insert(actor);
            let expires_at_ms = expires_at.as_millisecond();
            next_expires_at_ms = Some(match next_expires_at_ms {
                Some(current) => current.min(expires_at_ms),
                None => expires_at_ms,
            });
        }
    }
    TypingActorSnapshot {
        actors: actors.into_iter().collect(),
        next_expires_at_ms,
    }
}

pub(super) fn signal_actor_identity(value: &Value) -> Option<String> {
    serde_json::from_value::<arkret_sdk::ActorId>(value.clone())
        .ok()
        .map(|actor| actor.to_string())
}

pub(crate) fn sync_presence_actor(event: &Value) -> Option<String> {
    event.get("actor_id").and_then(signal_actor_identity)
}

/// Only the canonical, admitted Signal projection is consumed here.
pub(crate) fn sync_presence_state(event: &Value) -> Option<String> {
    event
        .get("state")
        .and_then(Value::as_str)
        .and_then(arkret_sdk::PresenceStatus::parse_wire)
        .map(|state| state.as_wire().to_owned())
}

/// Transient status message carried by a presence projection event
/// (profiles-presence.md §3.3). Fail-closed: values violating the wire
/// constraint are dropped rather than truncated.
pub(crate) fn sync_presence_status_message(event: &Value) -> Option<String> {
    event
        .get("status_message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .filter(|message| arkret_sdk::validate_status_message(message).is_ok())
        .map(ToOwned::to_owned)
}

pub(super) fn sync_presence_timestamp(
    event: &Value,
    field: &str,
) -> Option<arkret_canonical::Timestamp> {
    event
        .get(field)
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<arkret_canonical::Timestamp>().ok())
        .map(|value| value)
}

pub(super) fn sync_presence_event_is_live(event: &Value, now: arkret_canonical::Timestamp) -> bool {
    event.get("kind").and_then(Value::as_str) == Some("ak.presence")
        && sync_presence_timestamp(event, "expires_at").is_some_and(|expiry| expiry > now)
}

pub(crate) fn presence_projection_refresh_key(scope: &str, events: &[Value]) -> String {
    use std::hash::{Hash, Hasher};

    let mut projection = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_vec(events)
        .unwrap_or_default()
        .hash(&mut projection);
    format!("{scope}|{:016x}", projection.finish())
}

pub(crate) fn presence_maps_from_sync_events(
    events: &[Value],
    participants: &[String],
    principal_id: &str,
    account_label: &str,
) -> Option<PresenceMaps> {
    if events.is_empty() {
        return None;
    }
    let participant_by_identity = participants
        .iter()
        .filter_map(|participant| {
            serde_json::from_str::<arkret_sdk::ActorId>(participant)
                .ok()
                .map(|actor| (actor.to_string(), participant.clone()))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let account_identity = serde_json::from_str::<arkret_sdk::ActorId>(principal_id)
        .ok()
        .map(|actor| actor.to_string());
    let mut states = std::collections::BTreeMap::<String, String>::new();
    let mut labels = std::collections::BTreeMap::<String, String>::new();
    let mut status_messages = std::collections::BTreeMap::<String, String>::new();
    for did in participants {
        states.insert(
            did.clone(),
            if Some(did) == account_identity.as_ref() {
                "online".to_owned()
            } else {
                "offline".to_owned()
            },
        );
        if Some(did) == account_identity.as_ref()
            && let Some(label) = clean_participant_display_name(account_label, Some(did))
        {
            labels.insert(did.clone(), label);
        }
    }
    let now = arkret_canonical::Timestamp::now();
    let mut presence_by_actor = std::collections::BTreeMap::<
        String,
        (
            Vec<arkret_sdk::PresenceStatus>,
            Option<(Option<arkret_canonical::Timestamp>, String, String)>,
        ),
    >::new();
    for event in events {
        let Some(actor_core) = sync_presence_actor(event) else {
            continue;
        };
        let Some(actor) = participant_by_identity.get(&actor_core).cloned() else {
            continue;
        };
        if !sync_presence_event_is_live(event, now) {
            continue;
        }
        let Some(state) = sync_presence_state(event)
            .as_deref()
            .and_then(arkret_sdk::PresenceStatus::parse_wire)
        else {
            continue;
        };
        let entry = presence_by_actor.entry(actor).or_default();
        entry.0.push(state);
        if let Some(message) = sync_presence_status_message(event) {
            // `expires_at` rather than `sent_at`: the Signal receive engine no
            // longer publishes a sender instant (see `live_body_value`), and
            // the effective expiry orders one actor's presence bodies the same
            // way for a fixed TTL profile.
            let candidate = (
                sync_presence_timestamp(event, "expires_at"),
                event
                    .get("device_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                message,
            );
            if entry.1.as_ref().is_none_or(|current| candidate > *current) {
                entry.1 = Some(candidate);
            }
        }
    }
    let matched_remote = presence_by_actor
        .keys()
        .any(|actor| Some(actor) != account_identity.as_ref());
    for (actor, (actor_states, status_message)) in presence_by_actor {
        states.insert(
            actor.clone(),
            arkret_sdk::aggregate_presence_states(actor_states)
                .as_wire()
                .to_owned(),
        );
        if let Some((_, _, message)) = status_message {
            status_messages.insert(actor, message);
        }
    }
    matched_remote.then_some((states, labels, status_messages))
}

pub(crate) fn chat_messages_from_local_state_with_sidecar(
    state: &ClientLocalState,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
    chat_messages_from_local_state_for_realm_with_sidecar(state, "", state_store, decrypt_identity)
}

pub(crate) fn chat_messages_from_local_state_for_realm_with_sidecar(
    state: &ClientLocalState,
    realm_id: &str,
    state_store: Option<&LocalStateStore>,
    decrypt_identity: Option<(&arkret_sdk::AccountId, &str, &arkret_sdk::DeviceId)>,
) -> Vec<ChatMessage> {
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
    fold_event_list_into_chat_messages(Vec::new(), realm_id, &events, state_store, decrypt_identity)
}

/// Bounded originals selected by the durable search index at one current cut.
/// Reuse the renderer's proof/decrypt/revision reducer without consulting the
/// holder's raw-operation audit or retired timeline projections.
pub(crate) fn chat_messages_from_search_originals(
    rows: &[arkret_sdk::CommittedEventFullView],
    store: &LocalStateStore,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> Vec<ChatMessage> {
    let events = rows
        .iter()
        .filter_map(|row| serde_json::to_value(&row.event).ok())
        .collect::<Vec<_>>();
    fold_event_list_into_chat_messages(
        Vec::new(),
        "",
        &events,
        Some(store),
        Some((authority, authority.principal_id.as_str(), device)),
    )
}
