//! Unread projection accounting used by notification audio.
use serde_json::Value;

use crate::state::{ClientLocalState, StoredNotification};

#[cfg(test)]
fn unread_notification_count(snapshot: &ClientLocalState) -> usize {
    let index = std::cell::OnceCell::new();
    let mut evaluator = Default::default();
    snapshot
        .notification_projection
        .iter()
        .filter(|item| {
            notification_unread(item, snapshot)
                && alert_sound(
                    item,
                    snapshot,
                    None,
                    arkret_canonical::Timestamp::now(),
                    &mut evaluator,
                    &index,
                ) != chime::NotificationSound::None
        })
        .count()
}

#[derive(Default)]
pub(crate) struct AlertHistory {
    generation: Option<u64>,
    evaluator: chime::NotificationEvaluator,
    seen: std::collections::HashSet<String>,
}

impl AlertHistory {
    pub(crate) fn update(
        &mut self,
        store: &crate::state::LocalStateStore,
        generation: u64,
    ) -> chime::NotificationSound {
        let enabled = super::notification_sound_enabled(store);
        store.with_unoverlaid_account_fields(|state| {
            self.observe(state, Some(store), generation, enabled)
        })
    }

    fn observe(
        &mut self,
        state: &ClientLocalState,
        store: Option<&crate::state::LocalStateStore>,
        generation: u64,
        enabled: bool,
    ) -> chime::NotificationSound {
        use chime::NotificationSound;
        let notify = self.generation.replace(generation) == Some(generation) && enabled;
        if !notify {
            self.evaluator = Default::default();
        }
        let mut sound = NotificationSound::None;
        let now = arkret_canonical::Timestamp::now();
        let mut seen =
            std::collections::HashSet::with_capacity(state.notification_projection.len());
        let index = std::cell::OnceCell::new();
        for item in &state.notification_projection {
            let id = item.notification_id();
            if notify
                && !self.seen.contains(&id)
                && sound != NotificationSound::Critical
                && notification_unread(item, state)
            {
                let next = alert_sound(item, state, store, now, &mut self.evaluator, &index);
                if next != NotificationSound::None {
                    sound = next;
                }
            }
            seen.insert(id);
        }
        self.seen = seen;
        sound
    }
}

fn alert_body(store: Option<&crate::state::LocalStateStore>, block: &Value) -> Option<String> {
    let inline = block.get("body")?.as_str()?;
    if block.get("kind").and_then(Value::as_str) == Some(arkret_sdk::CONTENT_KIND_LONG_TEXT)
        && let Some(blob) = block.get("blob_ref").and_then(Value::as_str)
        && let Some(text) = store.and_then(|store| crate::content::loaded_long_text(store, blob))
    {
        return Some(text);
    }
    Some(inline.to_owned())
}

// Push policy controls alerting only. Never mark a notification read because
// it was muted, and never substitute an unverified gateway preview for a body.
fn decrypted_alert_body(
    store: &crate::state::LocalStateStore,
    event: &arkret_sdk::Event,
) -> Option<String> {
    let realm = event.require_realm_id().ok()?;
    let grant = store.session_grant()?;
    if store.active_authority().as_ref() != Some(&grant.account_id)
        || grant
            .grant_expires_at
            .is_some_and(|expiry| expiry <= arkret_canonical::Timestamp::now())
    {
        return None;
    }
    let domain = crate::identity::committed_sender::verified_chat_sender_domain_for_realm(
        realm.as_str(),
        &serde_json::to_value(event).ok()?,
        Some(store),
        Some((
            &grant.account_id,
            grant.account_id.principal_id.as_str(),
            &grant.device_id,
        )),
    )?;
    let block = crate::views::chat::model::decrypt_chat_encrypted_content_value(
        store,
        realm.as_str(),
        &grant.account_id,
        &grant.device_id,
        event,
        event.payload.get("encrypted_content")?,
        Some(&domain),
    )?;
    alert_body(Some(store), &block)
}

// Borrow one immutable snapshot for this batch. Never carry an index across
// decryption, redaction or account changes. No allocation on the fast path.
#[derive(Default)]
struct AlertIndex<'a> {
    events: std::collections::HashMap<&'a str, &'a arkret_sdk::Event>,
    redactions: std::collections::HashMap<&'a str, Vec<&'a arkret_sdk::ScopeRef>>,
}

impl<'a> AlertIndex<'a> {
    fn build(events: impl Iterator<Item = &'a arkret_sdk::Event>) -> Self {
        let mut index = Self::default();
        for event in events {
            index.events.entry(event.event_id.as_str()).or_insert(event);
            if event.kind == arkret_sdk::EventKind::MessageRedact
                && let Some(id) = event.payload.get("message_id").and_then(Value::as_str)
            {
                index
                    .redactions
                    .entry(id)
                    .or_default()
                    .push(&event.scope_ref);
            }
        }
        index
    }

    fn source(&self, id: &str, realm: Option<&str>) -> Option<&'a arkret_sdk::Event> {
        let &event = self.events.get(id)?;
        (event.realm_id().as_ref().map(|id| id.as_str()) == realm).then_some(event)
    }

    fn redacted(&self, target: &str, scope: &arkret_sdk::ScopeRef) -> bool {
        self.redactions
            .get(target)
            .is_some_and(|scopes| scopes.contains(&scope))
    }
}

fn alert_sound<'a>(
    value: &StoredNotification,
    state: &'a ClientLocalState,
    store: Option<&crate::state::LocalStateStore>,
    now: arkret_canonical::Timestamp,
    evaluator: &mut chime::NotificationEvaluator,
    index: &std::cell::OnceCell<AlertIndex<'a>>,
) -> chime::NotificationSound {
    use chime::NotificationSound;
    let is_sidecar = value.realm_id().is_some_and(|id| {
        state.verified_sidecar_current.contains_key(id)
            || state.verified_sidecar_current_watermarks.contains_key(id)
    });
    let realm_watch_level = value
        .realm_id()
        .and_then(|id| state.realm_watch_levels.get(id).copied());
    if realm_watch_level == Some(crate::notification_rules::WatchLevel::Muted) {
        return NotificationSound::None;
    }
    if realm_watch_level.is_none()
        && state.notification_push_rules.is_none()
        && state.notification_dnd_settings.is_none()
        && state.client_blocklist.is_empty()
    {
        return NotificationSound::Default;
    }
    let source = value.source_event_id().and_then(|id| {
        let index = index.get_or_init(|| {
            AlertIndex::build(state.verified_poll_inputs.iter().map(|row| &row.event))
        });
        index
            .source(id, value.realm_id())
            .map(|event| (event, index))
    });
    let mut context = chime::NotificationEvalContext {
        now: Some(now),
        is_sidecar,
        assigned_to_actor: value.notification_kind() == arkret_sdk::NotificationKind::Assignment,
        schedule_target: value.notification_kind() == arkret_sdk::NotificationKind::Schedule,
        realm_watch_level,
        notification_kind: crate::state::projection::notifications::notification_kind_wire(
            &value.notification_kind(),
        )
        .to_owned(),
        mentions_actor: Some(value.notification_kind() == arkret_sdk::NotificationKind::Mention),
        is_direct_message: value
            .realm_id()
            .map(|id| state.direct_conversation_peers.contains_key(id)),
        ..Default::default()
    };
    if let Some((event, index)) = source {
        context.event_kind = event.kind.as_str().to_owned();
        context.sender_actor_id = Some(event.actor_id.clone());
        context.scope_ref = Some(event.scope_ref.clone());
        if !is_sidecar {
            context.strand_id = event
                .payload
                .get("strand_id")
                .or_else(|| event.payload.get("creation_context")?.get("strand_id"))
                .and_then(Value::as_str)
                .or_else(|| value.strand_id())
                .and_then(|s| arkret_sdk::StrandId::new(s).ok());
            context.strand_tracks = arkret_push::push_rule_core::notification_tracks(
                &event.kind,
                &event.payload,
                context.strand_id.as_ref(),
            );
        }
        if matches!(
            event.kind,
            arkret_sdk::EventKind::MessageCreate | arkret_sdk::EventKind::MessageRevise
        ) {
            let message = arkret_sdk::MessageId::from_event_id(&event.event_id);
            let target = event
                .payload
                .get("message_id")
                .and_then(Value::as_str)
                .unwrap_or(message.as_str());
            let redacted = index.redacted(target, &event.scope_ref);
            if !redacted {
                context.is_e2ee = event.payload.get("encrypted_content").is_some();
                if context.is_e2ee {
                    context.body = store.and_then(|store| decrypted_alert_body(store, event));
                    context.local_decrypted = context.body.is_some();
                } else {
                    context.body = event
                        .payload
                        .get("content")
                        .and_then(|block| alert_body(store, block));
                }
            }
        }
    }
    if let Some(body) = context.body.as_deref() {
        use arkret_models_collaboration::objects::productivity::AccountBlocklistSurface;
        let mut surfaces = vec![AccountBlocklistSurface::Notifications];
        if context.mentions_actor == Some(true) {
            surfaces.push(AccountBlocklistSurface::Mentions);
        }
        if context.is_direct_message == Some(true) {
            surfaces.push(AccountBlocklistSurface::Dm);
        }
        if crate::account_data::suppresses_keyword(&state.client_blocklist, body, &surfaces) {
            return NotificationSound::None;
        }
    }
    let decision = evaluator.evaluate(
        state.notification_push_rules.as_ref(),
        state.notification_dnd_settings.as_ref(),
        &context,
    );
    if !decision.should_notify {
        NotificationSound::None
    } else if state.notification_push_rules.is_none() {
        NotificationSound::Default
    } else {
        decision.sound
    }
}

pub(crate) fn notification_unread(value: &StoredNotification, snapshot: &ClientLocalState) -> bool {
    if notification_suppressed(value, snapshot) {
        return false;
    }
    let state = snapshot
        .notification_client_state
        .get(&value.notification_id());
    let (read, archived) = notification_wire_state(value);
    !read
        && !archived
        && !state.is_some_and(|state| state.read || state.archived)
        && !notification_value_read_by_cursor(value, snapshot)
}

fn notification_value_read_by_cursor(
    value: &StoredNotification,
    local_state: &ClientLocalState,
) -> bool {
    let Some(source_event_id) = value.source_event_id() else {
        return false;
    };
    let realm_id = value.realm_id().unwrap_or_default();
    if realm_id.trim().is_empty() || source_event_id.trim().is_empty() {
        return false;
    }
    let scope = crate::navigation_notifications::event_read_scope(value, local_state);
    cursor_covers(local_state, realm_id, source_event_id, &scope)
}

pub(crate) fn cursor_covers(
    local_state: &ClientLocalState,
    realm_id: &str,
    source_event_id: &str,
    scope: &arkret_sdk::ReadCursorScope,
) -> bool {
    local_state.read_cursors.values().any(|marker| {
        if marker.body.realm_id != realm_id || &marker.body.read_scope != scope {
            return false;
        }
        if marker.body.position.event_id.as_str() == source_event_id {
            return true;
        }
        let positions = &local_state.verified_message_commits;
        let source = positions
            .iter()
            .find(|item| item.accepted_ref.event_id.as_str() == source_event_id);
        let cursor = positions
            .iter()
            .find(|item| item.accepted_ref.event_id == marker.body.position.event_id);
        source.zip(cursor).is_some_and(|(source, cursor)| {
            source.accepted_ref.stream_ref == cursor.accepted_ref.stream_ref
                && source.strand_id == cursor.strand_id
                && source.track_name == cursor.track_name
                && source.accepted_ref.stream_position <= cursor.accepted_ref.stream_position
        })
    })
}

fn notification_wire_state(value: &StoredNotification) -> (bool, bool) {
    match value {
        StoredNotification::Event { notification, .. } => match notification.state {
            arkret_sdk::NotificationState::Unread => (false, false),
            arkret_sdk::NotificationState::Read => (true, false),
            arkret_sdk::NotificationState::Dismissed | arkret_sdk::NotificationState::Archived => {
                (true, true)
            }
        },
        StoredNotification::Invite { .. } => (false, false),
    }
}

pub(crate) fn notification_suppressed(
    value: &StoredNotification,
    state: &ClientLocalState,
) -> bool {
    notification_filter(value, state).unwrap_or(true)
}

/// Pending evidence blocks presentation only. It must never acknowledge
/// the notification or remove the shared message.
pub(crate) fn notification_filter(
    value: &StoredNotification,
    state: &ClientLocalState,
) -> Option<bool> {
    use arkret_models_collaboration::objects::productivity::AccountBlocklistSurface;
    let StoredNotification::Event {
        notification,
        source_actor,
    } = value
    else {
        return Some(false);
    };
    if value
        .realm_id()
        .is_some_and(|realm| state.realm_read_denied(realm))
    {
        return Some(true);
    }
    if state.client_blocklist.is_empty() {
        return Some(false);
    }
    let preview = notification.preview.as_ref();
    let flag = |key| {
        preview
            .and_then(|preview| preview.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let event_kind = preview
        .and_then(|preview| preview.get("event_kind"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            crate::state::projection::notifications::notification_kind_wire(
                &notification.notification_kind,
            )
        });
    let mut surfaces = vec![AccountBlocklistSurface::Notifications];
    if flag("mentions_actor")
        || notification.notification_kind == arkret_sdk::NotificationKind::Mention
    {
        surfaces.push(AccountBlocklistSurface::Mentions);
    }
    if flag("is_direct_message")
        || value.realm_id().is_some_and(|realm| {
            state.direct_conversation_peers.contains_key(realm)
                || state.realm_collaboration_roles.contains_key(realm)
        })
    {
        surfaces.push(AccountBlocklistSurface::Dm);
    }
    if event_kind.starts_with("ak.contact.") {
        surfaces.push(AccountBlocklistSurface::Contacts);
    }
    if event_kind.starts_with("ak.call.") {
        surfaces.push(AccountBlocklistSurface::Calls);
    }
    if event_kind.starts_with("ak.applet.") {
        surfaces.push(AccountBlocklistSurface::Applets);
    }
    let arkret_sdk::NotificationSource::Event(source) = &notification.source;
    // Neither the recipient, a Direct peer nor preview metadata proves authorship.
    let sender = state
        .verified_message_commits
        .iter()
        .find(|item| {
            item.accepted_ref.event_id == source.source_event_id
                && item.scope_ref == source.scope_ref
        })
        .map(|item| &item.actor_id)
        .or(source_actor.as_ref());
    crate::account_data::notification_actor_filter(&state.client_blocklist, sender, &surfaces)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn index_keeps_event_ownership_and_redactions_snapshot_local() {
        use arkret_wire::{AccountId, ActorId, DidCoreId, RealmId, ScopeRef};
        let realm = RealmId::new("ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-").unwrap();
        let other = RealmId::new("ak:realm:ASIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi").unwrap();
        let scope = ScopeRef::realm(realm.clone());
        let actor = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let event = arkret_wire::test_support::raw_event_for_actor_at(
            "ak.message.redact",
            scope.clone(),
            actor,
            serde_json::json!({"message_id":"target"}),
            "2026-04-26T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap();
        let index = AlertIndex::build(std::iter::once(&event));
        assert_eq!(
            index.source(event.event_id.as_str(), Some(realm.as_str())),
            Some(&event)
        );
        assert!(
            index
                .source(event.event_id.as_str(), Some(other.as_str()))
                .is_none()
        );
        assert!(index.redacted("target", &scope));
        assert!(!index.redacted("target", &ScopeRef::realm(other)));
        assert!(!AlertIndex::default().redacted("target", &scope));
    }

    #[test]
    fn new_ids_sound_even_when_counts_match_but_session_changes_and_muting_do_not() {
        use chime::NotificationSound::{Default as Audible, None as Silent};
        let mut history = AlertHistory::default();
        let state = |ordinal| ClientLocalState {
            notification_projection: vec![
                crate::state::projection::notifications::test_event_notification(
                    ordinal,
                    arkret_sdk::NotificationKind::Message,
                    "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
                    None,
                    serde_json::json!({}),
                ),
            ]
            .into(),
            ..Default::default()
        };
        assert_eq!(history.observe(&state(1), None, 1, true), Silent);
        assert_eq!(history.observe(&state(2), None, 1, true), Audible);
        assert_eq!(history.observe(&state(2), None, 1, true), Silent);
        assert_eq!(history.observe(&state(3), None, 1, false), Silent);
        assert_eq!(history.observe(&state(3), None, 1, true), Silent);
        assert_eq!(history.observe(&state(4), None, 2, true), Silent);
    }

    #[test]
    fn alert_watch_and_explicit_critical_action_are_respected() {
        let realm = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let mut state = ClientLocalState::default();
        state.realm_watch_levels.insert(
            realm.to_owned(),
            crate::notification_rules::WatchLevel::MentionsOnly,
        );
        let mut history = AlertHistory::default();
        history.observe(&state, None, 1, true);
        let item = |id, kind| {
            crate::state::projection::notifications::test_event_notification(
                id,
                kind,
                realm,
                None,
                serde_json::json!({}),
            )
        };
        state.notification_projection = vec![item(1, arkret_sdk::NotificationKind::Message)].into();
        assert_eq!(
            history.observe(&state, None, 1, true),
            chime::NotificationSound::None
        );
        state.notification_push_rules = Some(chime::parse_push_rules(&serde_json::json!({"rules":[{
            "rule_key":"override.urgent","kind":"override","enabled":true,"evaluation_locus":"client",
            "conditions":[{"kind":"mentions_actor"}],"actions":["notify","sound_critical"]
        }]})).unwrap());
        state.notification_projection = vec![item(2, arkret_sdk::NotificationKind::Mention)].into();
        assert_eq!(
            history.observe(&state, None, 1, true),
            chime::NotificationSound::Critical
        );
    }

    #[test]
    fn alert_rules_never_match_unverified_preview_or_change_read_state() {
        let value = crate::state::projection::notifications::test_event_notification(
            1,
            arkret_sdk::NotificationKind::Message,
            "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
            None,
            serde_json::json!({"event_kind":"ak.message.create", "body":"urgent"}),
        );
        let snapshot = ClientLocalState {
            notification_projection: vec![value.clone()].into(),
            notification_push_rules: Some(chime::parse_push_rules(&serde_json::json!({"rules":[{
                "rule_key":"alert","kind":"content","enabled":true,"evaluation_locus":"client",
                "conditions":[{"kind":"contains_keyword","keywords":["urgent"]}],"actions":["notify"]
            }]})).unwrap()),
            ..Default::default()
        };
        assert_eq!(unread_notification_count(&snapshot), 0);
        assert!(notification_unread(&value, &snapshot));
    }

    #[test]
    fn unread_notification_count_ignores_read_and_archived_items() {
        let realm_id = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let mut projection = (1..=5)
            .map(|ordinal| {
                crate::state::projection::notifications::test_event_notification(
                    ordinal,
                    arkret_sdk::NotificationKind::Message,
                    realm_id,
                    None,
                    serde_json::json!({}),
                )
            })
            .collect::<Vec<_>>();
        if let crate::state::StoredNotification::Event { notification, .. } = &mut projection[1] {
            notification.state = arkret_sdk::NotificationState::Read;
        }
        if let crate::state::StoredNotification::Event { notification, .. } = &mut projection[4] {
            notification.state = arkret_sdk::NotificationState::Archived;
        }
        let mut snapshot = ClientLocalState {
            notification_projection: projection.into(),
            ..ClientLocalState::default()
        };
        snapshot.notification_client_state.insert(
            snapshot.notification_projection[2].notification_id(),
            crate::state::NotificationClientState {
                read: true,
                archived: false,
            },
        );
        snapshot.notification_client_state.insert(
            snapshot.notification_projection[3].notification_id(),
            crate::state::NotificationClientState {
                read: false,
                archived: true,
            },
        );

        assert_eq!(unread_notification_count(&snapshot), 1);
    }

    #[test]
    fn mention_waits_for_exact_sender_and_keeps_another_station_visible() {
        use arkret_models_collaboration::objects::productivity::AccountBlocklistSurface;
        let blocked = crate::test_support::account_actor("did:web:bob.example");
        let other = arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
            "did:web:bob.example",
            "did:web:another.example",
        ));
        let mut item = crate::state::projection::notifications::test_event_notification(
            3,
            arkret_sdk::NotificationKind::Mention,
            "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
            None,
            serde_json::json!({"sender_actor_id": other}),
        );
        let rule = crate::account_data::new_blocklist_entry(
            crate::account_data::BlocklistUiTargetKind::Actor,
            &blocked.to_string(),
            None,
            vec![AccountBlocklistSurface::Mentions],
            None,
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
        let mut state = ClientLocalState {
            client_blocklist: vec![rule].into(),
            ..Default::default()
        };
        assert_eq!(notification_filter(&item, &state), None);
        assert!(!notification_unread(&item, &state));
        state.client_blocklist[0].expires_at = Some(arkret_canonical::Timestamp::now());
        assert!(notification_unread(&item, &state));
        state.client_blocklist[0].expires_at = None;
        if let StoredNotification::Event { source_actor, .. } = &mut item {
            *source_actor = Some(blocked.clone());
        }
        assert_eq!(notification_filter(&item, &state), Some(true));
        if let StoredNotification::Event { source_actor, .. } = &mut item {
            *source_actor = Some(other);
        }
        assert!(notification_unread(&item, &state));
        if let StoredNotification::Event { source_actor, .. } = &mut item {
            *source_actor = Some(blocked);
        }
        assert!(!notification_unread(&item, &state));
        state.client_blocklist.clear();
        assert!(notification_unread(&item, &state));
    }

    #[test]
    fn unread_notification_count_excludes_contact_attention_for_all_three_modes() {
        use arkret_models_collaboration::objects::productivity::{
            AccountBlocklistMode, AccountBlocklistSurface,
        };

        let realm_id = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let mut contact_notification =
            crate::state::projection::notifications::test_event_notification(
                1,
                arkret_sdk::NotificationKind::Message,
                realm_id,
                None,
                serde_json::json!({"event_kind": "ak.contact.requested"}),
            );
        let message_notification = crate::state::projection::notifications::test_event_notification(
            2,
            arkret_sdk::NotificationKind::Message,
            realm_id,
            None,
            serde_json::json!({"event_kind": "ak.message.create"}),
        );
        let actor = crate::test_support::account_actor("did:web:contact.example");
        if let StoredNotification::Event { source_actor, .. } = &mut contact_notification {
            *source_actor = Some(actor.clone());
        }
        let mut entry = crate::account_data::new_blocklist_entry(
            crate::account_data::BlocklistUiTargetKind::Actor,
            &actor.to_string(),
            None,
            vec![AccountBlocklistSurface::Contacts],
            None,
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
        let mut snapshot = ClientLocalState {
            notification_projection: vec![contact_notification, message_notification].into(),
            client_blocklist_revision: 7,
            ..ClientLocalState::default()
        };
        assert_eq!(unread_notification_count(&snapshot), 2);
        for mode in [
            AccountBlocklistMode::Block,
            AccountBlocklistMode::Hide,
            AccountBlocklistMode::Mute,
        ] {
            entry.mode = mode;
            snapshot.client_blocklist = vec![entry.clone()].into();
            assert_eq!(unread_notification_count(&snapshot), 1);
        }
        snapshot.client_blocklist_revision = 8;
        snapshot.client_blocklist.clear();
        assert_eq!(unread_notification_count(&snapshot), 2);
    }
}
