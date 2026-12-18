//! Unread projection accounting used by notification audio.
use serde_json::Value;

use crate::state::{ClientLocalState, StoredNotification};

pub(crate) fn unread_notification_count(snapshot: &ClientLocalState) -> usize {
    snapshot
        .notification_projection
        .iter()
        .filter(|value| notification_unread(value, snapshot))
        .count()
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
    use arkret_models_collaboration::objects::productivity::AccountBlocklistSurface;
    let StoredNotification::Event { notification, .. } = value else {
        return false;
    };
    if value
        .realm_id()
        .is_some_and(|realm| state.realm_read_denied(realm))
    {
        return true;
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
    let sender = value
        .source_event_id()
        .and_then(|id| {
            state
                .verified_message_commits
                .iter()
                .find(|item| item.accepted_ref.event_id.as_str() == id)
        })
        .map(|item| item.actor_id.clone())
        .or_else(|| {
            value
                .realm_id()
                .and_then(|realm| state.direct_conversation_peers.get(realm))
                .map(|peer| peer.contact_actor_id())
        })
        .unwrap_or_else(|| notification.actor_id.clone());
    crate::account_data::suppresses_notifications(
        &state.client_blocklist,
        &sender.to_string(),
        &surfaces,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn unread_notification_count_excludes_contact_attention_for_all_three_modes() {
        use arkret_models_collaboration::objects::productivity::{
            AccountBlocklistMode, AccountBlocklistSurface,
        };

        let realm_id = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let contact_notification = crate::state::projection::notifications::test_event_notification(
            1,
            arkret_sdk::NotificationKind::Message,
            realm_id,
            None,
            serde_json::json!({"event_kind": "ak.contact.request"}),
        );
        let message_notification = crate::state::projection::notifications::test_event_notification(
            2,
            arkret_sdk::NotificationKind::Message,
            realm_id,
            None,
            serde_json::json!({"event_kind": "ak.message.create"}),
        );
        let actor = match &contact_notification {
            crate::state::StoredNotification::Event { notification, .. } => &notification.actor_id,
            _ => unreachable!(),
        };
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
