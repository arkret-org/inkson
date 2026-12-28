use arkret_sdk::CommittedEventView;
use arkret_wire::{CurrentSelector, CurrentState};
use serde_json::Value;

use super::*;

fn current_target(row: &CurrentState) -> Option<&str> {
    let CurrentState::Value {
        selector, value, ..
    } = row;
    if let CurrentSelector::ObjectRedaction { target_ref } = selector {
        return Some(target_ref.as_str());
    }
    if !matches!(value["state"].as_str(), Some("redacted" | "tombstoned")) {
        return None;
    }
    match selector {
        CurrentSelector::Strand { strand_id } => Some(strand_id.as_str()),
        CurrentSelector::Space { space_id } => Some(space_id.as_str()),
        CurrentSelector::ActorProfile { actor_profile_id } => Some(actor_profile_id.as_str()),
        CurrentSelector::Relation { .. } => value["id"].as_str(),
        CurrentSelector::MessageRevision { message_id } => Some(message_id.as_str()),
        _ => None,
    }
}

// An Event target never implies a Message target, even when the two ids
// share digest bytes. Structural references to a cropped object stay intact.
fn matches_original(value: &Value, redacted: &BTreeSet<String>) -> bool {
    let event = value.get("event").unwrap_or(value);
    if event["event_id"]
        .as_str()
        .is_some_and(|id| redacted.contains(id))
    {
        return true;
    }
    let payload = event.get("payload").unwrap_or(event);
    let kind = event["kind"].as_str().unwrap_or_default();
    let Some(domain) = kind.strip_prefix("ak.").and_then(|k| k.split('.').next()) else {
        return event["id"].as_str().is_some_and(|id| redacted.contains(id));
    };
    if kind == arkret_wire::event_kind_str::MESSAGE_REDACT
        || kind == arkret_wire::event_kind_str::REDACTION
    {
        return false;
    }
    if (kind.ends_with(".create") || kind == arkret_wire::event_kind_str::RELATION_REPLACE)
        && let Some(id) = event["event_id"]
            .as_str()
            .and_then(|id| id.strip_prefix("ak:event:"))
        && redacted.contains(&format!("ak:{domain}:{id}"))
    {
        return true;
    }
    // Relation replacement creates a new edge. Its old_relation_id only
    // refers to the previous edge and cannot select the new edge for eviction.
    let key = match domain {
        "message" => "message_id",
        "space" => "space_id",
        "strand" => "strand_id",
        "relation" => "relation_id",
        "actor_profile" => "actor_profile_id",
        "reaction" => "target_ref",
        _ => return false,
    };
    [key, "target_ref", "id"]
        .iter()
        .any(|&k| payload[k].as_str().is_some_and(|id| redacted.contains(id)))
}

impl LocalStateStore {
    pub(crate) fn evict_redacted_material<'a>(
        &mut self,
        realm: &str,
        events: impl Iterator<Item = &'a CommittedEventView>,
        rows: &[CurrentState],
    ) -> anyhow::Result<()> {
        let mut redacted: BTreeSet<String> = rows
            .iter()
            .filter_map(current_target)
            .map(str::to_owned)
            .collect();
        // A late Full replay must not refill an already installed terminal
        // projection. Withheld reads remain temporary and are not added here.
        let mut events = events.peekable();
        if events.peek().is_some()
            && let Some(current) = self
                .current_product_view()
                .filter(|cut| cut.realm_id == realm)
        {
            redacted.extend(
                current
                    .entries
                    .iter()
                    .filter_map(current_target)
                    .map(str::to_owned),
            );
        }
        for view in events {
            match view {
                CommittedEventView::Withheld(held) => {
                    redacted.insert(held.commit.event_ref.to_string());
                }
                CommittedEventView::Full(full) => {
                    let key = match full.event.kind.as_str() {
                        arkret_wire::event_kind_str::MESSAGE_REDACT => "message_id",
                        arkret_wire::event_kind_str::REDACTION => "target_ref",
                        _ => continue,
                    };
                    if let Some(target) = full.event.payload.get(key).and_then(Value::as_str) {
                        redacted.insert(target.to_owned());
                    }
                }
            }
        }
        if redacted.is_empty() {
            return Ok(());
        }
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        let mut digests = BTreeSet::new();
        let mut changed = false;
        let mut discard = |value: &Value| {
            if !matches_original(value, &redacted) {
                return false;
            }
            changed = true;
            let event = value.get("event").unwrap_or(value);
            use arkret_event_draft::EventContentEnvelopesExt as _;
            if let Ok(original) = serde_json::from_value::<arkret_sdk::Event>(event.clone())
                && let Ok(slots) = original.event_content_envelopes()
            {
                for slot in slots {
                    if let Ok(digest) = slot.envelope.payload_digest() {
                        digests.insert(digest.to_string());
                    }
                }
            }
            if let Some(digest) = event["payload_digest"].as_str() {
                digests.insert(digest.to_owned());
            }
            true
        };
        let previous_raw = self.cached.raw_operations.len();
        self.cached.raw_operations.retain(|item| {
            item.realm_id.as_deref() != Some(realm)
                || (!discard(&item.payload) && !redacted.contains(&item.operation_id))
        });
        self.cached.history_exchange_originals.retain(|_, full| {
            full.event.scope_ref.effective_scope_key().ok() != Some(realm)
                || !discard(&serde_json::to_value(&full.event).unwrap_or(Value::Null))
        });
        let mut original_removed = false;
        if let Some(map) = self.cached.encrypted_originals.get_mut(realm) {
            let previous = map.len();
            map.retain(|id, raw| {
                serde_json::from_str::<Value>(raw).is_ok_and(|value| !discard(&value))
                    && !redacted.contains(id.as_str())
            });
            original_removed = map.len() != previous;
        }
        if let Some(map) = self.cached.member_identity_events.get_mut(realm) {
            for key in map.keys().cloned().collect::<Vec<_>>() {
                if let Some(events) = map.get_mut(&key) {
                    events.retain(|value| !discard(value));
                }
            }
        }
        if let Some(projection) = self.cached.realm_tree_projections.get_mut(realm)
            && let Some(rows) = projection
                .get_mut("committed_events")
                .and_then(Value::as_array_mut)
        {
            for row in rows {
                if discard(row)
                    && let Some(commit) = row.get("commit").cloned()
                {
                    *row = serde_json::json!({"commit":commit,"event_disclosure":{"status":"withheld"}});
                }
            }
        }
        changed |= original_removed || previous_raw != self.cached.raw_operations.len();
        if let Some(map) = self.cached.mls_decrypted_plaintext.get_mut(realm) {
            map.retain(|digest, _| !digests.contains(digest));
        }
        if let Some(map) = self.cached.mls_private_plaintext.get_mut(realm) {
            let previous = map.len();
            map.retain(|id, _| !redacted.contains(id));
            changed |= map.len() != previous;
        }
        let removed: Vec<_> = self
            .cached
            .notification_projection
            .iter()
            .filter(|item| {
                item.realm_id() == Some(realm)
                    && (item
                        .source_event_id()
                        .is_some_and(|event| redacted.contains(event))
                        || crate::navigation_notifications::message_target(item)
                            .is_some_and(|message| redacted.contains(message.as_str())))
            })
            .map(|item| item.notification_id())
            .collect();
        if removed.is_empty() && !changed {
            return Ok(());
        }
        if !removed.is_empty() {
            for id in &removed {
                self.cached
                    .notification_client_state
                    .entry(id.clone())
                    .or_default()
                    .archived = true;
            }
            self.cached
                .notification_projection
                .retain(|item| !removed.contains(&item.notification_id()));
        }

        self.flush()?;
        self.persist_e2ee_plaintext_cache_if_ready();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crop_is_scoped_to_original_or_object() {
        let create = serde_json::json!({"kind":"ak.message.create","event_id":"ak:event:test","payload":{"strand_id":"ak:strand:x"}});
        let revise = serde_json::json!({"kind":"ak.message.revise","event_id":"ak:event:rev","payload":{"message_id":"ak:message:test"}});
        let targets = BTreeSet::from(["ak:event:test".into(), "ak:strand:x".into()]);
        assert!(matches_original(&create, &targets));
        assert!(!matches_original(&revise, &targets));
        let targets = BTreeSet::from(["ak:message:test".into()]);
        assert!(matches_original(&create, &targets));
        assert!(matches_original(&revise, &targets));
        assert!(matches_original(
            &serde_json::json!({"kind":"ak.reaction.add","payload":{"target_ref":"ak:message:test"}}),
            &targets
        ));
    }
    #[test]
    fn replacing_a_relation_creates_a_new_target() {
        let replace = serde_json::json!({"kind":"ak.relation.replace","event_id":"ak:event:new","payload":{"old_relation_id":"ak:relation:old"}});
        assert!(matches_original(
            &replace,
            &BTreeSet::from(["ak:relation:new".into()])
        ));
        assert!(!matches_original(
            &replace,
            &BTreeSet::from(["ak:relation:old".into()])
        ));
    }
}
