//! Read-only notification preview text for the dashboard.
use std::collections::BTreeMap;

use serde_json::Value;

use crate::state::StoredNotification;
use crate::state::projection::notifications::default_notification_title;

fn notification_preview(value: &StoredNotification) -> Option<&BTreeMap<String, Value>> {
    match value {
        StoredNotification::Event { notification, .. } => notification.preview.as_ref(),
        StoredNotification::Invite { .. } => None,
    }
}

fn preview_string(value: &StoredNotification, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        notification_preview(value)?
            .get(*key)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    })
}

pub(super) fn notification_title_is_key(value: &StoredNotification) -> bool {
    value.agent_runtime_approval().is_some() || preview_string(value, &["title"]).is_none()
}

pub(super) fn notification_title(value: &StoredNotification, kind: &str) -> String {
    if value.agent_runtime_approval().is_some() {
        return "notifications.runtime_approval.title".to_owned();
    }
    match value {
        StoredNotification::Event { .. } => preview_string(value, &["title"])
            .unwrap_or_else(|| default_notification_title(kind).to_owned()),
        StoredNotification::Invite { .. } => default_notification_title("invite").to_owned(),
    }
}

pub(super) fn notification_body_translation(
    value: &StoredNotification,
) -> Option<(&'static str, Vec<(&'static str, String)>)> {
    if value.agent_runtime_approval().is_some() {
        return Some(("notifications.runtime_approval.body", vec![]));
    }
    match value {
        StoredNotification::Event { .. } => preview_string(value, &["body", "summary"])
            .is_none()
            .then_some(("notifications.default_body", vec![])),
        StoredNotification::Invite { invite } => Some((
            "notifications.invite_body",
            vec![(
                "realm",
                crate::views::helpers::short_protocol_id(invite.realm_id.as_str()),
            )],
        )),
    }
}

pub(super) fn notification_body(value: &StoredNotification) -> String {
    if value.agent_runtime_approval().is_some() {
        return "Review the pending Agent runtime key request.".to_owned();
    }
    match value {
        StoredNotification::Event { .. } => {
            preview_string(value, &["body", "summary"]).unwrap_or_else(|| "Notification".to_owned())
        }
        // The Invite object carries no Realm title, so the short protocol id is
        // the only name available before the accept flow resolves a preview.
        StoredNotification::Invite { invite } => format!(
            "You were invited to join {}.",
            crate::views::helpers::short_protocol_id(invite.realm_id.as_str())
        ),
    }
}
