//! Typed notification projection and reducer.
//!
//! Wire `NotificationDelta` values are never persisted as current
//! notifications. Event notifications, open Agent approvals, and pending
//! invites are displayed here after Garth folds the account notification channel.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::account_subscribe_projections::MemberRosterMembership;
use arkret_models_kernel::governance::invite_addressing::InviteDeliveryEntry;
#[cfg(test)]
use arkret_models_kernel::governance::operation_wire::Invite;
#[cfg(test)]
use arkret_sdk::Notification;
use arkret_sdk::sync::{NotificationData, NotificationDelta, RealmSyncEntry};
use arkret_sdk::{NotificationKind, RealmId};
#[cfg(test)]
use serde_json::Value;

use crate::state::{StoredInviteNotification, StoredNotification};

/// Realms whose typed roster records this actor's membership as exactly
/// `join`.
///
/// The set a projection map's keys describe is "Realms the server told us
/// about" — it includes discoverable previews and Realms this actor was only
/// invited or knocked into. Treating that set as membership is what once
/// deleted a pending invite notification before it could be folded. So the
/// distinction is carried by a type constructed from a typed member roster,
/// without inferring authorization from a projection merely existing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct JoinedRealmIds(BTreeSet<String>);

impl JoinedRealmIds {
    /// From the sync response's typed Realm roster.
    ///
    /// `actor` is this account's complete ActorId. Membership is judged on the
    /// whole value: the same principal joined at another Station is a different
    /// account, and treating its row as ours would hide a Realm invite this
    /// account never accepted (account-lifecycle.md §156).
    pub(crate) fn from_realm_entries(
        entries: &BTreeMap<RealmId, RealmSyncEntry>,
        actor: &arkret_sdk::ActorId,
    ) -> Self {
        Self(
            entries
                .iter()
                .filter(|(_, entry)| actor_is_joined_member(entry, actor))
                .map(|(realm_id, _)| realm_id.as_str().to_owned())
                .collect(),
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn contains(&self, realm_id: &str) -> bool {
        self.0.contains(realm_id)
    }
}

pub(crate) fn actor_is_joined_member(entry: &RealmSyncEntry, actor: &arkret_sdk::ActorId) -> bool {
    entry.member_roster.as_ref().is_some_and(|roster| {
        roster.entries.iter().any(|member| {
            member.actor_id == *actor && member.membership == MemberRosterMembership::Join
        })
    })
}

pub(crate) fn notification_kind_wire(kind: &NotificationKind) -> &'static str {
    match kind {
        NotificationKind::Message => "message",
        NotificationKind::Mention => "mention",
        NotificationKind::Reply => "reply",
        NotificationKind::Assignment => "assignment",
        NotificationKind::Schedule => "schedule",
        NotificationKind::Invite => "invite",
        NotificationKind::Reaction => "reaction",
        NotificationKind::Policy => "policy",
        NotificationKind::Call => "call",
        NotificationKind::Applet => "applet",
        NotificationKind::Agent => "agent",
        NotificationKind::Moderation => "moderation",
        NotificationKind::System => "system",
    }
}

/// Project a newly received holder-private invite delivery into the local
/// notification inbox.
///
/// The delivery cell is the normative live notify carrier. It deliberately
/// does not contain the complete Invite object, but it does contain the stable
/// invite/Realm identities and the receipt timestamp needed by the inbox. A
/// drawer renders this durable local projection directly; it does not issue a
/// second authz Invite read to manufacture notification state.
pub(crate) fn upsert_invite_delivery_notification(
    current: &mut Vec<StoredNotification>,
    entry: &InviteDeliveryEntry,
) {
    current.retain(|candidate| {
        candidate.invite().is_none_or(|invite| {
            invite.invite_id != entry.invite_id && invite.realm_id != entry.realm_id
        })
    });
    current.push(StoredNotification::Invite {
        invite: StoredInviteNotification {
            inviter_account_id: Some(entry.inviter_account_id.clone()),
            invite_id: entry.invite_id.clone(),
            realm_id: entry.realm_id.clone(),
            // This is the time the notify carrier reached the holder's
            // account, which is the relevant ordering point for the inbox.
            created_at: entry.received_at,
        },
    });
}

/// Materialize one validated account-subscribe upsert into the display-side
/// Notification model.
///
/// The delta's typed union is authoritative. Ordinary rows deliberately omit
/// recipient and inbox state, while Agent approval rows carry only their
/// account-private artifact coordinate. Re-serializing either branch and
/// guessing the old full-Notification shape would reintroduce wire fields the
/// current protocol removed.
pub(crate) fn display_notification(
    delta: &NotificationDelta,
    recipient_actor: &arkret_sdk::ActorId,
) -> arkret_sdk::Result<StoredNotification> {
    let recipient = recipient_actor.as_account_id().ok_or_else(|| {
        arkret_sdk::Error::Protocol(
            "notification recipient must be a complete account ActorId".to_owned(),
        )
    })?;
    let notification = match (&delta.id, delta.data.as_ref()) {
        (
            arkret_sdk::NotificationIdentity::Projection(delivered_id),
            Some(NotificationData::OrdinaryProjection(content)),
        ) => content.clone().into_notification(
            recipient,
            delivered_id.clone(),
            arkret_sdk::NotificationState::Unread,
        )?,
        _ => {
            return Err(arkret_sdk::Error::Protocol(
                "notification upsert does not match its typed identity branch".to_owned(),
            ));
        }
    };
    notification.validate()?;
    Ok(StoredNotification::Event {
        source_actor: None,
        notification: Box::new(notification),
    })
}

/// i18n key for the default notification title.
pub(crate) fn default_notification_title(kind: &str) -> &'static str {
    match kind {
        "invite" => "notifications.default_title.invite",
        "reaction" => "notifications.default_title.reaction",
        "mention" => "notifications.default_title.mention",
        "assignment" => "notifications.default_title.assignment",
        "schedule" => "notifications.default_title.schedule",
        _ => "notifications.default_title.message",
    }
}

/// Determine whether a notification originates from a bridged `ActorId::Ghost`
/// (`0807` §2.5). Verified local event provenance takes precedence over preview
/// metadata so an untrusted preview cannot spoof or suppress Ghost attribution.
pub(crate) fn notification_is_ghost_authored(
    item: &StoredNotification,
    state: Option<&crate::state::ClientLocalState>,
) -> bool {
    let StoredNotification::Event { notification, .. } = item else {
        return false;
    };
    let arkret_sdk::NotificationSource::Event(source) = &notification.source;
    if let Some(state) = state {
        let target_event = source.source_event_id.as_str();
        for record in &state.raw_operations {
            let matches_event = record.operation_id == target_event
                || record
                    .payload
                    .get("event_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(target_event);
            if !matches_event {
                continue;
            }
            if let Some(actor_val) = record
                .payload
                .get("actor_id")
                .or_else(|| record.payload.pointer("/event/actor_id"))
                && let Ok(actor) = serde_json::from_value::<arkret_sdk::ActorId>(actor_val.clone())
            {
                return actor.as_realm_ghost_id().is_some();
            }
        }
    }
    let Some(preview) = notification.preview.as_ref() else {
        return false;
    };
    for key in ["sender_actor_id", "author_actor_id", "actor_id"] {
        if let Some(value) = preview.get(key)
            && let Ok(actor) = serde_json::from_value::<arkret_sdk::ActorId>(value.clone())
        {
            return actor.as_realm_ghost_id().is_some();
        }
    }
    if let Some(ghost_val) = preview.get("realm_ghost_id")
        && serde_json::from_value::<arkret_sdk::RealmGhostId>(ghost_val.clone()).is_ok()
    {
        return true;
    }
    false
}

#[cfg(test)]
pub(crate) fn test_event_notification(
    ordinal: u64,
    kind: NotificationKind,
    realm_id: &str,
    source_event_id: Option<&str>,
    preview: Value,
) -> StoredNotification {
    let source_event_id = source_event_id.map(ToOwned::to_owned).unwrap_or_else(|| {
        let mut digest = [0_u8; 32];
        digest[..8].copy_from_slice(&ordinal.to_be_bytes());
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, digest)
            .to_string()
    });
    StoredNotification::Event {
        source_actor: None,
        notification: Box::new(Notification {
            id: arkret_sdk::derive_notification_projection_id(
                crate::mls_api_helpers::local_account_actor_id("did:web:alice.example")
                    .expect("valid test actor")
                    .as_account_id()
                    .expect("account"),
                &arkret_sdk::ScopeRef::Realm {
                    realm_id: arkret_sdk::RealmId::new(realm_id.to_owned()).expect("Realm"),
                },
                &arkret_sdk::EventId::new(source_event_id.clone()).expect("Event"),
                arkret_sdk::OrdinaryNotificationKind::try_from(&kind)
                    .expect("ordinary notification kind"),
            )
            .expect("valid test notification id")
            .into(),
            schema: arkret_sdk::NotificationSchema::V1,
            actor_id: crate::mls_api_helpers::local_account_actor_id("did:web:alice.example")
                .expect("valid test actor"),
            source: arkret_sdk::NotificationSource::Event(arkret_sdk::NotificationEventSource {
                source_event_id: arkret_sdk::EventId::new(source_event_id)
                    .expect("valid test Event id"),
                scope_ref: arkret_sdk::ScopeRef::Realm {
                    realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())
                        .expect("valid test Realm id"),
                },
                source_ref: None,
                strand_id: preview
                    .get("strand_id")
                    .and_then(Value::as_str)
                    .map(|value| {
                        arkret_sdk::StrandId::new(value.to_owned()).expect("valid test Strand id")
                    }),
                track_name: preview
                    .get("track_name")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }),
            notification_kind: kind,
            priority: arkret_sdk::NotificationPriority::Normal,
            state: arkret_sdk::NotificationState::Unread,
            preview: preview.as_object().map(|object| {
                object
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            }),
            created_at: "2026-05-29T00:00:00.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .expect("valid test timestamp")
                + jiff::SignedDuration::from_secs(ordinal as i64),
            updated_at: None,
        }),
    }
}

#[cfg(test)]
pub(crate) fn test_invite(ordinal: u64, realm_id: &str) -> Invite {
    // Frozen accepted Event identities keep this projection helper honest:
    // tests must not manufacture Event tokens by mutating bytes or truncating
    // an ordinal into a digest-shaped buffer.
    let invite_event_id = match ordinal {
        1 => "ak:event:AVcXEfJCoV9ydvyShgTJWTjBgeMxd7RTn-vxyjJj70BD",
        0x10 => "ak:event:AYYa5sMg42gq2sCKD5eAndBtYb2F6W4k_AK-c5l_KDWF",
        0x11 => "ak:event:Afab7TswzXygzB72iKHz5hHvOQNcFdGZSuVfr1sdl2HA",
        99 => "ak:event:ASis-E9AaWZ7FbUsZJMfg3XeRgIqBNYupIr3JDSTcvtM",
        0xbb => "ak:event:AXVaAVgJFKciaxCSX0EDb06FldpREjeSNx3e2AAsxwsL",
        other => panic!("missing frozen invite Event fixture for ordinal {other}"),
    };
    let invite_event_id =
        arkret_sdk::EventId::new(invite_event_id.to_owned()).expect("valid test Event token");
    Invite {
        extensions: Default::default(),
        id: arkret_sdk::InviteId::from_event_id(&invite_event_id),
        schema: "ak.schema.invite.v1".to_owned(),
        realm_id: arkret_sdk::RealmId::new(realm_id.to_owned()).expect("valid test Realm id"),
        inviter_account_id: arkret_sdk::AccountId::new(
            crate::mls_api_helpers::principal_core_id("did:web:alice.example")
                .expect("valid test inviter"),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        invitee_account_id: arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        introduction_evidence_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(
            b"test invitation introduction",
        ))
        .unwrap(),
        state: arkret_sdk::InviteState::Pending,
        expires_at: "2027-05-29T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .expect("valid test timestamp"),
        created_at: "2026-05-29T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .expect("valid test timestamp"),
        updated_by: None,
        updated_at: None,
    }
}

#[cfg(test)]
mod ghost_attribution_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn notification_ghost_attribution_prefers_verified_event_and_falls_back_to_typed_preview() {
        let realm = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
        let realm_id = arkret_sdk::RealmId::new(realm).unwrap();
        let ghost_id = arkret_sdk::RealmGhostId::from_creation(
            realm_id,
            &arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [9; 32]),
        );
        let ghost_actor = arkret_sdk::ActorId::ghost(ghost_id);
        let ghost_notice = test_event_notification(
            1,
            NotificationKind::Message,
            realm,
            None,
            json!({
                "body": "bridged external message",
                "sender_actor_id": ghost_actor,
            }),
        );
        assert!(notification_is_ghost_authored(&ghost_notice, None));

        let human_actor = crate::mls_api_helpers::local_account_actor_id("did:web:bob.example")
            .expect("valid human actor");
        let human_notice = test_event_notification(
            2,
            NotificationKind::Message,
            realm,
            None,
            json!({
                "body": "native message",
                "sender_actor_id": human_actor,
            }),
        );
        assert!(!notification_is_ghost_authored(&human_notice, None));

        // Verified local event provenance overrides any spoofed preview metadata.
        let mut state = crate::state::ClientLocalState::default();
        state.raw_operations.push(crate::state::RawOperationRecord {
            operation_id: ghost_notice.source_event_id().unwrap().to_owned(),
            realm_id: Some(realm.to_owned()),
            received_at: arkret_canonical::Timestamp::now(),
            payload: json!({
                "event_id": ghost_notice.source_event_id().unwrap(),
                "actor_id": human_actor,
            }),
        });
        assert!(!notification_is_ghost_authored(&ghost_notice, Some(&state)));
    }
}
