//! Account-scoped presentation of pending actions and unread source events.
use std::collections::{BTreeMap, BTreeSet};

use arkret_sdk::{NotificationKind, NotificationSource};

use crate::models::ContactView;
use crate::presentation::InksonContext;
use crate::routes::Route;
use crate::state::{ClientLocalState, StoredInviteNotification, StoredNotification};

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct NavigationNotifications {
    pub invites: Vec<StoredInviteNotification>,
    pub realms: BTreeMap<String, Vec<StoredNotification>>,
    pub chats: BTreeMap<String, Vec<StoredNotification>>,
    pub contacts: usize,
    pub approvals: usize,
    pub account_events: Vec<StoredNotification>,
}

pub(crate) fn pending_contact(row: &ContactView, state: &ClientLocalState) -> bool {
    row.state == arkret_sdk::ContactState::PendingIncoming
        && !crate::account_data::hides_contact_request(
            &state.client_blocklist,
            &row.peer.contact_actor_id(),
        )
}

impl NavigationNotifications {
    pub fn current(context: &InksonContext) -> Self {
        let Some(account) = context.active_account.get() else {
            return Self::default();
        };
        let mut model = Self::from_state(&context.snapshot(), &context.contact_rows.get());
        if let Some(items) = model
            .realms
            .remove(account.principal_control_realm_id.as_str())
        {
            model.account_events = items;
        }
        model
    }

    pub fn from_state(state: &ClientLocalState, contacts: &[ContactView]) -> Self {
        let mut result = Self {
            contacts: contacts
                .iter()
                .filter(|row| pending_contact(row, state))
                .count(),
            ..Self::default()
        };
        let mut events = BTreeMap::new();
        for item in state.notification_projection.iter() {
            if let Some(invite) = item.invite() {
                if !state
                    .notification_client_state
                    .get(&item.notification_id())
                    .is_some_and(|overlay| overlay.archived)
                    && state
                        .invite_credential_for(invite.invite_id.as_str())
                        .is_some()
                {
                    result.invites.push(invite.clone());
                }
                continue;
            }
            if item.agent_runtime_approval().is_some() {
                if item.agent_runtime_approval_agent_id().is_some()
                    && item
                        .approval_expires_at()
                        .is_none_or(|expiry| expiry > chrono::Utc::now())
                {
                    result.approvals += 1;
                }
                continue;
            }
            let (Some(realm), Some(event)) = (item.realm_id(), item.source_event_id()) else {
                continue;
            };
            let kind = crate::state::projection::notifications::notification_kind_wire(
                &item.notification_kind(),
            );
            if state.realm_watch_levels.get(realm)
                == Some(&crate::notification_rules::WatchLevel::Muted)
                || state.muted_notification_kinds.get(kind) == Some(&false)
                || !crate::notification_sound::notification_unread(item, state)
            {
                continue;
            }
            let rank = match item.notification_kind() {
                NotificationKind::Mention => 0,
                NotificationKind::Reply => 1,
                NotificationKind::Message => 3,
                _ => 2,
            };
            let entry = events.entry((realm, event)).or_insert((rank, item));
            if rank < entry.0 {
                *entry = (rank, item);
            }
        }
        for ((realm, _), (_, item)) in events {
            let groups = if is_direct(state, contacts, realm) {
                &mut result.chats
            } else {
                &mut result.realms
            };
            groups
                .entry(realm.to_owned())
                .or_default()
                .push(item.clone());
        }
        for items in result.chats.values_mut().chain(result.realms.values_mut()) {
            items.sort_by_key(|item| std::cmp::Reverse(item.created_at()));
        }
        result
            .invites
            .sort_by_key(|invite| std::cmp::Reverse(invite.created_at));
        result
    }

    pub fn badge(&self, section: &str, settings: usize) -> String {
        let count = match section {
            "realms" if self.invites.is_empty() && !self.realms.is_empty() => return "•".into(),
            "realms" => self.invites.len(),
            "private-chats" => self.chats.len(),
            "contacts" => self.contacts,
            "agents" => self.approvals,
            "settings" if settings == 0 && !self.account_events.is_empty() => return "•".into(),
            "settings" => settings,
            _ => 0,
        };
        match count {
            0 => String::new(),
            100.. => "99+".into(),
            _ => count.to_string(),
        }
    }
}

pub(crate) fn is_direct(state: &ClientLocalState, contacts: &[ContactView], realm: &str) -> bool {
    state.direct_conversation_peers.contains_key(realm)
        || state.realm_collaboration_roles.get(realm)
            == Some(&arkret_sdk::CollaborationRealmRole::DirectConversation)
        || contacts.iter().any(|row| {
            row.direct_conversation
                .iter()
                .chain(
                    row.contact_agent_projections
                        .iter()
                        .filter_map(|agent| agent.direct_conversation.as_ref()),
                )
                .any(|summary| summary.realm_id.as_str() == realm)
        })
}

pub(crate) fn settings_actions(context: &InksonContext) -> Vec<(&'static str, Route)> {
    let mut items = Vec::new();
    if context.active_account.get().is_some() {
        if context.needs_device_authorization.get() {
            items.push(("device_authorization.title", Route::SettingsDevicesPair));
        }
        if context.needs_mls_unlock.get()
            || context.needs_mls_backup.get()
            || context.needs_mls_recovery_setup.get()
        {
            items.push(("settings.section.recovery", Route::SettingsRecovery));
        }
    }
    items
}

pub(crate) fn summary(context: &InksonContext, item: &StoredNotification) -> String {
    let kind =
        crate::state::projection::notifications::notification_kind_wire(&item.notification_kind());
    let label = context.tr(&format!("dashboard.notification_kind.{kind}"));
    if let StoredNotification::Event { notification, .. } = item
        && let Some(preview) = &notification.preview
        && let Some(text) = ["body", "summary", "title"]
            .iter()
            .find_map(|key| preview.get(*key).and_then(|v| v.as_str()))
            .filter(|text| !text.is_empty())
    {
        return format!("{label} · {text}");
    }
    label
}

pub(crate) fn message_target(item: &StoredNotification) -> Option<String> {
    let StoredNotification::Event { notification, .. } = item else {
        return None;
    };
    let NotificationSource::Event(source) = &notification.source else {
        return None;
    };
    if let Some(arkret_sdk::NotificationSourceRef::Message(message)) = &source.source_ref {
        return Some(message.to_string());
    }
    matches!(
        notification.notification_kind,
        NotificationKind::Message | NotificationKind::Mention | NotificationKind::Reply
    )
    .then(|| arkret_sdk::MessageId::from_event_id(&source.source_event_id).to_string())
}

pub(crate) fn destination(item: &StoredNotification, direct: bool) -> Route {
    let realm_id = item.realm_id().unwrap_or_default().to_owned();
    if item.invite().is_some() {
        return Route::RealmsManage;
    }
    if item.agent_runtime_approval().is_some() {
        return Route::SettingsSection {
            section: "agents".into(),
            filter: String::new(),
        };
    }
    let strand = match item {
        StoredNotification::Event { notification, .. }
            if matches!(
                notification.notification_kind,
                NotificationKind::Assignment | NotificationKind::Schedule
            ) =>
        {
            match &notification.source {
                NotificationSource::Event(source) => match &source.source_ref {
                    Some(arkret_sdk::NotificationSourceRef::Strand(strand)) => {
                        Some(strand.to_string())
                    }
                    _ => item.strand_id().map(str::to_owned),
                },
                _ => None,
            }
        }
        _ => item.strand_id().map(str::to_owned),
    };
    if direct {
        return strand.map_or(Route::PrivateChats, |strand_id| Route::DirectConversation {
            realm_id,
            strand_id,
        });
    }
    match item.notification_kind() {
        NotificationKind::Assignment | NotificationKind::Schedule => strand.map_or_else(
            || Route::KanbanRealm {
                realm_id: realm_id.clone(),
            },
            |task_id| Route::KanbanTask {
                realm_id: realm_id.clone(),
                task_id,
                tab: String::new(),
            },
        ),
        NotificationKind::Applet if !realm_id.is_empty() => Route::RealmApplets { realm_id },
        NotificationKind::Applet => Route::Applets,
        NotificationKind::Moderation | NotificationKind::Policy => Route::RealmAdmin { realm_id },
        _ => {
            if let Some(strand_id) = strand {
                Route::ChatThread {
                    realm_id,
                    strand_id,
                }
            } else if let Some(message) = message_target(item) {
                Route::Chat { realm_id, message }
            } else {
                Route::Realm { realm_id }
            }
        }
    }
}

pub(crate) fn event_read_scope(
    item: &StoredNotification,
    state: &ClientLocalState,
) -> arkret_sdk::ReadCursorScope {
    let StoredNotification::Event { notification, .. } = item else {
        return arkret_sdk::ReadCursorScope::realm();
    };
    let NotificationSource::Event(source) = &notification.source else {
        return arkret_sdk::ReadCursorScope::realm();
    };
    if let Some(root) = message_thread_root(state, &source.source_event_id) {
        return arkret_sdk::ReadCursorScope::thread(root.as_str());
    }
    match &source.strand_id {
        Some(strand) => arkret_sdk::ReadCursorScope::strand(
            strand.as_str(),
            Some(source.track_name.as_deref().unwrap_or("discussion")),
        ),
        None => state
            .verified_message_commits
            .iter()
            .find(|item| item.accepted_ref.event_id == source.source_event_id)
            .map(|item| {
                arkret_sdk::ReadCursorScope::strand(
                    item.strand_id.as_str(),
                    Some(item.track_name.as_str()),
                )
            })
            .unwrap_or_else(arkret_sdk::ReadCursorScope::realm),
    }
}

pub(crate) fn message_thread_root(
    state: &ClientLocalState,
    event: &arkret_sdk::EventId,
) -> Option<arkret_sdk::MessageId> {
    let mut next = event.clone();
    let mut visited = BTreeSet::new();
    let mut root = None;
    while visited.insert(next.clone()) {
        let Some(parent) = state
            .verified_message_commits
            .iter()
            .find(|item| item.accepted_ref.event_id == next)
            .and_then(|item| item.reply_to.clone())
        else {
            break;
        };
        next = parent.event_id();
        root = Some(parent);
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::VerifiedMessageCommit;
    use crate::state::projection::notifications::test_event_notification;

    #[test]
    fn navigation_notifications_count_conversations_and_keep_thread_cursors_independent() {
        let mut state = ClientLocalState::default();
        let realm =
            arkret_sdk::RealmId::new("ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1")
                .unwrap();
        let other = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let strand = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [3; 32],
        ));
        let preview = serde_json::json!({"strand_id":strand});
        let parent = test_event_notification(
            1,
            NotificationKind::Message,
            realm.as_str(),
            None,
            preview.clone(),
        );
        let reply =
            test_event_notification(2, NotificationKind::Reply, realm.as_str(), None, preview);
        let parent_id = arkret_sdk::EventId::new(parent.source_event_id().unwrap()).unwrap();
        let reply_id = arkret_sdk::EventId::new(reply.source_event_id().unwrap()).unwrap();
        let root = arkret_sdk::MessageId::from_event_id(&parent_id);
        let actor = crate::test_support::authority("did:web:bob.example");
        for (position, event_id, reply_to) in [
            (1, parent_id.clone(), None),
            (2, reply_id.clone(), Some(root.clone())),
        ] {
            state.verified_message_commits.push(VerifiedMessageCommit {
                reply_to,
                accepted_ref: arkret_sdk::CommittedEventRef {
                    event_id,
                    commit_id: arkret_sdk::RealmCommitId::from_digest([position as u8; 32]),
                    stream_ref: arkret_sdk::CommitStreamRef::Realm {
                        realm_id: realm.clone(),
                    },
                    stream_position: position,
                },
                actor_id: arkret_sdk::ActorId::account(actor.clone()),
                scope_ref: arkret_sdk::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                strand_id: strand.clone(),
                track_name: "discussion".into(),
            });
        }
        for id in [realm.as_str(), other] {
            state.realm_collaboration_roles.insert(
                id.to_owned(),
                arkret_sdk::CollaborationRealmRole::DirectConversation,
            );
        }
        state.notification_projection = vec![
            parent,
            reply,
            test_event_notification(
                3,
                NotificationKind::Message,
                other,
                None,
                serde_json::json!({}),
            ),
        ]
        .into();
        assert_eq!(
            NavigationNotifications::from_state(&state, &[]).badge("private-chats", 0),
            "2"
        );
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state::LocalStateStore::with_path(dir.path().join("state.json"));
        let mut marker = store
            .build_read_cursor_candidate(
                "did:web:bob.example",
                "ak:device:01964137-0000-7000-8000-000000000001",
                realm.to_string(),
                Some(strand.to_string()),
                reply_id.to_string(),
            )
            .unwrap();
        marker.body.read_scope = arkret_sdk::ReadCursorScope::thread(root.as_str());
        state.read_cursors.insert("thread".into(), marker.clone());
        let partial = NavigationNotifications::from_state(&state, &[]);
        assert_eq!(partial.chats[realm.as_str()].len(), 1);
        assert_eq!(
            partial.chats[realm.as_str()][0].source_event_id(),
            Some(parent_id.as_str())
        );
        marker.body.read_scope =
            arkret_sdk::ReadCursorScope::strand(strand.as_str(), Some("discussion"));
        marker.body.position.event_id = parent_id;
        state.read_cursors.insert("discussion".into(), marker);
        assert_eq!(
            NavigationNotifications::from_state(&state, &[]).badge("private-chats", 0),
            "1"
        );
    }
}
