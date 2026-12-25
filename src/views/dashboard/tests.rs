use arkret_sdk::contact_operations::ContactScope;
use serde_json::json;

use super::{
    contact_summary_delta, dashboard_contacts_summary, dashboard_recent_strands,
    projection_collection_label, projection_kind_label, recent_projection_collection_label,
};
use crate::models::{ContactView, RealmTreeNodeKind};
use crate::state::RawOperationRecord;

#[test]
fn recent_strands_table_labels_due_dates_and_renders_the_row() {
    use glory::render::{DocumentPart, Props};
    crate::i18n::with_test_locale(crate::i18n::UiLocale::En, || {
        let app = glory::App::memory();
        let row = ["A task", "Active", "2026-11-27"]
            .into_iter()
            .map(super::plain)
            .collect();
        app.mount(super::recent_strands_table(vec![row])).unwrap();
        app.flush().unwrap();
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        let mut headers = 0;
        let mut texts = Vec::new();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            pending.extend(node.children.iter().copied());
            if node
                .descriptor
                .view()
                .semantics
                .as_ref()
                .is_some_and(|semantics| {
                    semantics.document_part == Some(DocumentPart::ColumnHeader)
                })
            {
                headers += 1;
            }
            if let Props::Text(text) = node.descriptor.view().props {
                texts.push(text.content.clone());
            }
        }
        assert_eq!(headers, 3);
        for expected in [
            "Title",
            "State",
            "Due date",
            "A task",
            "Active",
            "2026-11-27",
        ] {
            assert!(texts.iter().any(|value| value == expected), "{expected}");
        }
    });
}

#[test]
fn projection_labels_follow_realm_space_kind() {
    // The helpers return i18n keys (translated at render via tr()).
    assert_eq!(
        projection_kind_label(RealmTreeNodeKind::Realm),
        "dashboard.node_kind.realm"
    );
    assert_eq!(
        projection_kind_label(RealmTreeNodeKind::Space),
        "dashboard.node_kind.space"
    );
    assert_eq!(
        projection_collection_label(true, false),
        "dashboard.collection.realms"
    );
    assert_eq!(
        recent_projection_collection_label(true, false),
        "dashboard.collection.recent_realms"
    );
    assert_eq!(
        recent_projection_collection_label(true, true),
        "dashboard.collection.recent_realms_and_spaces"
    );
}

#[test]
fn contact_summary_counts_actionable_rows() {
    fn contact(peer: &str, state: arkret_sdk::ContactState, direct_ready: bool) -> ContactView {
        ContactView {
            peer: arkret_sdk::contact_operations::ContactPeer::Human {
                account_id: arkret_sdk::AccountId::new(
                    crate::mls_api_helpers::principal_core_id(peer).unwrap(),
                    arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                ),
            },
            state,
            request_event_ref: None,
            request_message: None,
            response_event_ref: None,
            tombstone_event_ref: None,
            next_prepare_input: (state == arkret_sdk::ContactState::Accepted).then(|| {
                arkret_sdk::contact_operations::ContactNextPrepareInput {
                    contact_round_digest: arkret_sdk::Hash::new(
                        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    )
                    .unwrap(),
                    revision: 2,
                    predecessor_event_ref: arkret_sdk::EventId::new(
                        "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    )
                    .unwrap(),
                }
            }),
            granted_to_peer_scopes: Vec::new(),
            granted_by_peer_scopes: Vec::new(),
            bidirectional_scopes: Vec::new(),
            direct_conversation: direct_ready.then(|| arkret_sdk::DirectConversationSummary {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
                )
                .unwrap(),
                main_strand_id: arkret_sdk::StrandId::new(
                    "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1".to_owned(),
                )
                .unwrap(),
                binding_event_ref: arkret_sdk::EventId::new(
                    "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                )
                .unwrap(),
                state: arkret_sdk::DirectConversationSummaryState::Found,
            }),
            contact_agents: Vec::new(),
            peer_endpoint: None,
        }
    }

    let rows = vec![
        {
            let mut row = contact(
                "did:web:alice.example",
                arkret_sdk::ContactState::Accepted,
                false,
            );
            row.bidirectional_scopes = vec![ContactScope::DirectMessage];
            row
        },
        contact(
            "did:web:bob.example",
            arkret_sdk::ContactState::Accepted,
            true,
        ),
        contact(
            "did:web:casey.example",
            arkret_sdk::ContactState::PendingIncoming,
            false,
        ),
        contact(
            "did:web:drew.example",
            arkret_sdk::ContactState::Tombstoned,
            false,
        ),
    ];

    let summary = dashboard_contacts_summary(&rows);

    assert_eq!(summary.accepted, 2);
    assert_eq!(summary.pending(), 1);
    assert_eq!(summary.direct_ready, 2);
    assert_eq!(contact_summary_delta(&summary), "Pending 1 · Direct 2");
}

#[test]
fn recent_strands_use_only_sync_backed_operations_for_active_realm() {
    // Sync-backed record shape: the ingest funnel keys the record by the
    // ACCEPTED Event id, and the Strand is `retype(event_id)` — a create
    // payload names no object id of its own.
    let operation = |event_id: &str, realm_id: &str| RawOperationRecord {
        operation_id: event_id.to_owned(),
        realm_id: Some(realm_id.to_owned()),
        received_at: "2026-07-13T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap(),
        payload: json!({
            "kind": "ak.strand.create",
            "operation_id": event_id,
            "realm_id": realm_id,
            "write_state": "synced",
            "body": {
                "object": {
                    "realm_id": realm_id,
                    "metadata": { "title": event_id }
                }
            }
        }),
    };
    let realm_a = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    let realm_b = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
    let operations = vec![
        operation(
            "ak:event:AU2FuZ5Cmuwsb0J0xuJwH47SCEL34D7oJWb4JivTH934",
            realm_a,
        ),
        operation(
            "ak:event:AUg3kgXpMvW4kMuGtTepFkRVooX03jTSKInIfDj4dDvu",
            realm_b,
        ),
    ];

    let strands = dashboard_recent_strands(&operations, realm_a);

    assert_eq!(strands.len(), 1);
    assert_eq!(strands[0].realm_id, realm_a);
}

#[test]
fn dashboard_notification_previews_keep_literal_keys_and_defaults_follow_locale() {
    use super::dashboard_notification_summaries;
    use crate::state::projection::notifications::test_event_notification;
    use crate::state::{ClientLocalState, NotificationClientState};

    let realm = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
    let event = |ordinal, preview| {
        test_event_notification(
            ordinal,
            arkret_sdk::NotificationKind::Message,
            realm,
            None,
            preview,
        )
    };
    let defaults = event(901, json!({}));
    let literal = event(
        902,
        json!({
            "title": "notifications.default_title.message",
            "body": "Original {realm} {error} / 原文"
        }),
    );
    let literal_body_key = event(
        903,
        json!({"title": "Original {title}", "summary": "notifications.default_body"}),
    );
    let explicit_empty = event(904, json!({"title": "", "body": ""}));
    let archived = event(905, json!({"title": "Archived literal preview"}));
    let mut snapshot = ClientLocalState::default();
    snapshot.notification_client_state.insert(
        literal.notification_id(),
        NotificationClientState {
            read: true,
            archived: false,
        },
    );
    snapshot.notification_client_state.insert(
        archived.notification_id(),
        NotificationClientState {
            read: false,
            archived: true,
        },
    );
    snapshot.notification_projection = vec![
        defaults.clone(),
        literal.clone(),
        literal_body_key.clone(),
        explicit_empty.clone(),
        archived,
    ]
    .into();
    let rows = dashboard_notification_summaries(&snapshot);
    assert_eq!(
        rows.iter().map(|row| row.id.clone()).collect::<Vec<_>>(),
        vec![
            explicit_empty.notification_id(),
            literal_body_key.notification_id(),
            literal.notification_id(),
            defaults.notification_id(),
        ]
    );
    let by_id = |id: &str| rows.iter().find(|row| row.id == id).unwrap();
    assert!(by_id(&literal.notification_id()).read);
    let original_snapshot = snapshot.clone();
    for (language, title, body) in [
        (crate::i18n::UiLocale::En, "New message", "Notification"),
        (crate::i18n::UiLocale::Zh, "新消息", "通知"),
        (crate::i18n::UiLocale::En, "New message", "Notification"),
    ] {
        crate::i18n::with_test_locale(language, || {
            assert_eq!(by_id(&defaults.notification_id()).render_title(), title);
            assert_eq!(by_id(&defaults.notification_id()).render_body(), body);
            assert_eq!(
                by_id(&literal.notification_id()).render_title(),
                "notifications.default_title.message"
            );
            assert_eq!(
                by_id(&literal.notification_id()).render_body(),
                "Original {realm} {error} / 原文"
            );
            assert_eq!(
                by_id(&literal_body_key.notification_id()).render_title(),
                "Original {title}"
            );
            assert_eq!(
                by_id(&literal_body_key.notification_id()).render_body(),
                "notifications.default_body"
            );
            assert_eq!(by_id(&explicit_empty.notification_id()).render_title(), "");
            assert_eq!(by_id(&explicit_empty.notification_id()).render_body(), "");
            assert_eq!(dashboard_notification_summaries(&snapshot), rows);
            assert_eq!(
                snapshot.notification_projection,
                original_snapshot.notification_projection
            );
            assert_eq!(
                snapshot.notification_client_state,
                original_snapshot.notification_client_state
            );
        });
    }
}

#[test]
fn dashboard_invite_copy_retranslates_retained_summaries() {
    use super::dashboard_notification_summaries;
    use crate::state::projection::notifications::test_invite;
    use crate::state::{ClientLocalState, StoredInviteNotification, StoredNotification};

    let realm = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
    let invite = test_invite(1, realm);
    let mut snapshot = ClientLocalState::default();
    snapshot
        .notification_projection
        .push(StoredNotification::Invite {
            invite: StoredInviteNotification {
                inviter_account_id: None,
                invite_id: invite.id,
                realm_id: invite.realm_id,
                created_at: invite.created_at,
            },
        });
    let rows = dashboard_notification_summaries(&snapshot);
    assert_eq!(rows.len(), 1);
    let invitation = rows.iter().find(|row| row.kind == "invite").unwrap();
    let short_realm = crate::views::helpers::short_protocol_id(realm);
    for (language, invite_title) in [
        (crate::i18n::UiLocale::En, "Realm invite"),
        (crate::i18n::UiLocale::Zh, "Realm 邀请"),
        (crate::i18n::UiLocale::En, "Realm invite"),
    ] {
        crate::i18n::with_test_locale(language, || {
            assert_eq!(invitation.render_title(), invite_title);
            let invite_body = match language {
                crate::i18n::UiLocale::En => format!("You were invited to join {short_realm}."),
                crate::i18n::UiLocale::Zh => format!("你收到了加入 {short_realm} 的邀请。"),
            };
            assert_eq!(invitation.render_body(), invite_body);
            assert_eq!(dashboard_notification_summaries(&snapshot), rows);
        });
    }
}

#[test]
fn dashboard_notifications_flag_ghost_authored_sources() {
    use serde_json::json;

    use super::dashboard_notification_summaries;
    use crate::state::ClientLocalState;
    use crate::state::projection::notifications::test_event_notification;

    let realm = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
    let realm_id = arkret_sdk::RealmId::new(realm).unwrap();
    let ghost_id = arkret_sdk::RealmGhostId::from_creation(
        realm_id,
        &arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x44; 32]),
    );
    let ghost_notice = test_event_notification(
        1,
        arkret_sdk::NotificationKind::Reply,
        realm,
        None,
        json!({
            "body": "bridged reply",
            "sender_actor_id": arkret_sdk::ActorId::ghost(ghost_id),
        }),
    );
    let human_notice = test_event_notification(
        2,
        arkret_sdk::NotificationKind::Message,
        realm,
        None,
        json!({ "body": "native message" }),
    );
    let mut snapshot = ClientLocalState::default();
    snapshot.notification_projection = vec![ghost_notice.clone(), human_notice.clone()].into();
    let rows = dashboard_notification_summaries(&snapshot);
    let ghost_row = rows
        .iter()
        .find(|row| row.id == ghost_notice.notification_id())
        .unwrap();
    let human_row = rows
        .iter()
        .find(|row| row.id == human_notice.notification_id())
        .unwrap();
    assert!(ghost_row.is_ghost);
    assert!(!human_row.is_ghost);
}
