//! Core store persistence: cursors, projections, notifications,
//! watch levels, read cursors, push registration, OIDC / DPoP secure storage,
//! and account-scope lifecycle.

use super::*;

fn read_cursor_for(
    store: &LocalStateStore,
    realm_id: &str,
    topic_id: Option<&str>,
) -> Option<ReadMarkerRecord> {
    store
        .load()
        .read_cursors
        .get(&read_cursor_key(
            realm_id,
            &read_scope_for_cursor(realm_id, topic_id),
        ))
        .cloned()
}

#[test]
fn local_state_store_tracks_cursor_operations_and_projections() {
    let path = temp_state_path("tracks");
    let mut store = LocalStateStore::with_path(path);
    store.save_sync_cursor("sx:next");
    store.append_raw_operation(
        "01904100-0000-7000-8000-000000000101",
        Some("ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE".to_owned()),
        serde_json::json!({"type": "ak.message.create"}),
    );
    store.save_realm_tree_projection(
        "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE",
        serde_json::json!({"name": "Demo"}),
    );

    let state = store.load();
    assert_eq!(state.sync_cursor.as_deref(), Some("sx:next"));
    assert_eq!(
        state.raw_operations[0].operation_id,
        "01904100-0000-7000-8000-000000000101"
    );
    assert_eq!(
        state.realm_tree_projections["ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE"]["name"],
        "Demo"
    );
}

#[test]
fn raw_operation_upsert_is_noop_for_identical_payload() {
    let path = temp_state_path("raw-op-upsert-noop");
    let mut store = LocalStateStore::with_path(path);
    let payload = serde_json::json!({
        "kind": "ak.strand.create",
        "event_id": "ak:event:A5CjrOiB2Ou5vIR73MtO1wiMh7Rt344Nx5_IemCvaBts",
        "operation_id": "op-upsert-1",
        "write_state": "synced",
        "body": {
            "object": {
                "id": "ak:strand:A2cyp-wJlPuymjpJ-uzhnuAOjpb5swIvzF282O3Hpsuc",
                "metadata": { "title": "Card" }
            }
        }
    });

    assert!(store.upsert_raw_operation(
        "op-upsert-1",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        payload.clone()
    ));
    let first = store.load().raw_operations[0].clone();

    assert!(!store.upsert_raw_operation(
        "op-upsert-1",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        payload
    ));
    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(state.raw_operations[0].received_at, first.received_at);
    assert_eq!(state.raw_operations[0].payload, first.payload);
}

#[test]
fn raw_operation_upsert_reports_real_payload_changes() {
    let path = temp_state_path("raw-op-upsert-change");
    let mut store = LocalStateStore::with_path(path);
    let base = serde_json::json!({
        "kind": "ak.strand.update",
        "event_id": "ak:event:A4IDUD8Q8tl7ewzlG-L4VcakuszIKLzt14jlk_iVbMlo",
        "operation_id": "op-upsert-2",
        "write_state": "synced",
        "body": { "patch": { "title": { "$op": "set", "value": "Before" } } }
    });
    let enriched = serde_json::json!({
        "kind": "ak.strand.update",
        "event_id": "ak:event:A4IDUD8Q8tl7ewzlG-L4VcakuszIKLzt14jlk_iVbMlo",
        "operation_id": "op-upsert-2",
        "write_state": "synced",
        "synthesis_entry_id": "ak:synthesis:entry-1",
        "body": { "patch": { "title": { "$op": "set", "value": "After" } } }
    });

    assert!(store.upsert_raw_operation(
        "op-upsert-2",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        base
    ));
    assert!(store.upsert_raw_operation(
        "op-upsert-2",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        enriched
    ));
    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(
        state.raw_operations[0].payload["synthesis_entry_id"],
        "ak:synthesis:entry-1"
    );
    assert_eq!(
        state.raw_operations[0].payload["body"]["patch"]["title"]["value"],
        "After"
    );
}

#[test]
fn raw_operation_upsert_keeps_the_verified_envelope_under_a_later_holder_receipt() {
    let path = temp_state_path("raw-op-upsert-envelope");
    let mut store = LocalStateStore::with_path(path);
    let realm = Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned());
    let event_id = "ak:event:A4IDUD8Q8tl7ewzlG-L4VcakuszIKLzt14jlk_iVbMlo";
    store.append_raw_operation(
        "op-rsvp-local",
        realm.clone(),
        serde_json::json!({"kind": "ak.rsvp.set", "operation_id": "op-rsvp-local",
            "write_state": "queued", "body": {"event_strand_id": "s"}}),
    );
    store.upsert_raw_operation(
        event_id,
        realm.clone(),
        serde_json::json!({"kind": "ak.rsvp.set", "operation_id": event_id,
            "event_id": event_id, "local_operation_idempotency_alias": "op-rsvp-local",
            "write_state": "synced", "body": {"event_strand_id": "s"},
            "event": {"event_id": event_id, "kind": "ak.rsvp.set"}}),
    );
    store.upsert_raw_operation(
        event_id,
        realm,
        serde_json::json!({"kind": "ak.rsvp.set", "operation_id": event_id,
            "event_id": event_id, "local_operation_idempotency_alias": "op-rsvp-local",
            "write_state": "synced", "body": {"event_strand_id": "s"}}),
    );
    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(state.raw_operations[0].operation_id, "op-rsvp-local");
    assert_eq!(
        state.raw_operations[0].payload["event"]["event_id"],
        event_id
    );
}

#[test]
fn raw_operation_upsert_keeps_redaction_tombstone_over_plaintext_create() {
    let path = temp_state_path("raw-op-upsert-redacted");
    let mut store = LocalStateStore::with_path(path);
    let tombstone = serde_json::json!({
        "kind": "ak.message.create",
        "event_id": "ak:event:AvjbTlKsgMrdHA0cxqw1cfj_MTtMB-TEM07Fypa1kO3c",
        "message_id": "ak:message:AzDvYhWMGpOMfhBP_S-EiVteQXCF4nbozLCGcAUoJeFo",
        "redacted": true,
        "state": "redacted",
        "content": {"kind": "ak.content.text", "body": "[redacted]"}
    });
    let plaintext = serde_json::json!({
        "kind": "ak.message.create",
        "event_id": "ak:event:AvjbTlKsgMrdHA0cxqw1cfj_MTtMB-TEM07Fypa1kO3c",
        "message_id": "ak:message:AzDvYhWMGpOMfhBP_S-EiVteQXCF4nbozLCGcAUoJeFo",
        "content": {"kind": "ak.content.text", "body": "secret"}
    });

    assert!(store.upsert_raw_operation(
        "ak:event:AvjbTlKsgMrdHA0cxqw1cfj_MTtMB-TEM07Fypa1kO3c",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        tombstone
    ));
    assert!(!store.upsert_raw_operation(
        "ak:event:AvjbTlKsgMrdHA0cxqw1cfj_MTtMB-TEM07Fypa1kO3c",
        Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned()),
        plaintext
    ));
    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(state.raw_operations[0].payload["redacted"], true);
    assert_eq!(
        state.raw_operations[0].payload["content"]["body"],
        "[redacted]"
    );
}

#[test]
fn raw_operation_upsert_replaces_message_timeline_projection_by_message_id() {
    let path = temp_state_path("raw-op-upsert-message-id");
    let mut store = LocalStateStore::with_path(path);
    let realm_id = Some("ak:realm:ANoIW62UhXZPVnYmlcWdw9pgsz6DguGcC8BtiQ5cPCW0".to_owned());
    let message_id = "ak:message:AntDks2Ypq2edZVciQhfNWCud9e-LBe42626eTdnAitw";
    let original = serde_json::json!({
        "kind": "ak.message.create",
        "event_id": "ak:event:ApXhaaMwhtt1qJI3KzG1An1ycgAATlgkoY-sh0vvwPyg",
        "message_id": message_id,
        "content": {"kind": "ak.content.text", "body": "original"}
    });
    let revised_projection = serde_json::json!({
        "kind": "ak.message.create",
        "event_id": "ak:event:AQ5mkqPk7A8twbpnrMESIjejFOquaCm65zFB3pWgINVc",
        "message_id": message_id,
        "content": {"kind": "ak.content.text", "body": "edited"}
    });
    let redacted_projection = serde_json::json!({
        "kind": "ak.message.create",
        "event_id": "ak:event:AQ5mkqPk7A8twbpnrMESIjejFOquaCm65zFB3pWgINVc",
        "message_id": message_id,
        "redacted": true,
        "state": "redacted",
        "content": {"kind": "ak.content.text", "body": "[redacted]"}
    });

    assert!(store.upsert_raw_operation(
        "ak:event:ApXhaaMwhtt1qJI3KzG1An1ycgAATlgkoY-sh0vvwPyg",
        realm_id.clone(),
        original,
    ));
    assert!(store.upsert_raw_operation(
        "ak:event:AQ5mkqPk7A8twbpnrMESIjejFOquaCm65zFB3pWgINVc",
        realm_id.clone(),
        revised_projection,
    ));
    assert!(store.upsert_raw_operation(
        "ak:event:AQ5mkqPk7A8twbpnrMESIjejFOquaCm65zFB3pWgINVc",
        realm_id,
        redacted_projection,
    ));

    let state = store.load();
    assert_eq!(state.raw_operations.len(), 1);
    assert_eq!(
        state.raw_operations[0].payload["event_id"],
        "ak:event:AQ5mkqPk7A8twbpnrMESIjejFOquaCm65zFB3pWgINVc"
    );
    assert_eq!(
        state.raw_operations[0].payload["content"]["body"],
        "[redacted]"
    );
    assert_eq!(state.raw_operations[0].payload["redacted"], true);
}

#[test]
fn local_state_store_persists_to_disk_between_instances() {
    let path = temp_state_path("persisted");
    let mut writer = LocalStateStore::with_path(path.clone());
    writer.save_sync_cursor("sx:persisted");

    let reader = LocalStateStore::with_path(path);
    let state = reader.load();
    assert_eq!(state.sync_cursor.as_deref(), Some("sx:persisted"));
}

#[test]
fn local_state_store_persists_notifications_and_mute_preferences() {
    let path = temp_state_path("notifications");
    let mut store = LocalStateStore::with_path(path.clone());
    let notification = crate::state::projection::notifications::test_event_notification(
        1,
        arkret_sdk::NotificationKind::Message,
        "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
        None,
        serde_json::json!({"body": "Hello"}),
    );
    let notification_id = notification.notification_id();
    store.save_notification_projection(vec![notification]);
    store.set_notification_read(notification_id.clone(), true);
    store.set_notification_archived(notification_id.clone(), true);
    store.set_realm_muted(
        "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
        true,
    );
    store.set_notification_kind_enabled("message", false);

    let reader = LocalStateStore::with_path(path);
    assert_eq!(reader.notification_projection().len(), 1);
    assert!(!reader.notification_kind_enabled("message"));
}

#[test]
fn realm_watch_level_set_get_roundtrip() {
    let path = temp_state_path("watch-level-roundtrip");
    let mut store = LocalStateStore::with_path(path.clone());
    store.set_realm_watch_level(
        "ak:realm:ASN5uMi28AEbWgFm2GmchqhztuhBSoOzWPAht4VgFoXk",
        WatchLevel::All,
    );
    store.set_realm_watch_level(
        "ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo",
        WatchLevel::Muted,
    );
    // Setting the protocol default clears the override.
    store.set_realm_watch_level(
        "ak:realm:A07tgRPkVdM8D0plTHJpzI0saqQ6lVjWeBAfNVhSjnCE",
        WatchLevel::Participating,
    );
    store.set_realm_watch_level(
        "ak:realm:A07tgRPkVdM8D0plTHJpzI0saqQ6lVjWeBAfNVhSjnCE",
        WatchLevel::MentionsOnly,
    );

    let reader = LocalStateStore::with_path(path);
    assert_eq!(
        reader.realm_watch_level("ak:realm:ASN5uMi28AEbWgFm2GmchqhztuhBSoOzWPAht4VgFoXk"),
        WatchLevel::All
    );
    assert_eq!(
        reader.realm_watch_level("ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo"),
        WatchLevel::Muted
    );
    assert_eq!(
        reader.realm_watch_level("ak:realm:A07tgRPkVdM8D0plTHJpzI0saqQ6lVjWeBAfNVhSjnCE"),
        WatchLevel::MentionsOnly
    );
    assert!(
        !reader
            .realm_watch_levels()
            .contains_key("ak:realm:A07tgRPkVdM8D0plTHJpzI0saqQ6lVjWeBAfNVhSjnCE")
    );
    // The binary-mute helper only reports `Muted` realms.
    assert_eq!(
        reader.muted_realms(),
        vec!["ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo".to_owned()]
    );
}

#[test]
fn local_state_store_persists_private_read_cursors() {
    let path = temp_state_path("read-cursor");
    let mut store = LocalStateStore::with_path(path.clone());
    const DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000001";
    const REALM_ID: &str = "ak:realm:AV56KkeEaMSR4caEiVYFp1MtJk3sQ_Zn0VETrzEWQlU3";
    const EVENT_ID: &str = "ak:event:AapALysveT_m0ubp6kTGkXSK9371_ilR-kAJwNFmxyjr";
    let marker = store
        .build_read_cursor_candidate_for_test(
            "did:web:alice.example",
            DEVICE_ID,
            REALM_ID,
            None,
            EVENT_ID,
        )
        .unwrap();
    store.seed_read_cursor_projection(marker.clone()).unwrap();

    assert_eq!(marker.body.realm_id, REALM_ID);
    assert_eq!(marker.body.position.event_id.as_str(), EVENT_ID);
    assert_eq!(marker.body.read_scope.kind.as_str(), "realm");
    assert_eq!(marker.body.read_scope.track, None);

    let reader = LocalStateStore::with_path(path);
    let persisted = read_cursor_for(&reader, REALM_ID, None).expect("read marker persisted");
    assert_eq!(persisted.body, marker.body);
    assert_eq!(persisted.actor, "did:web:alice.example");
    assert_eq!(persisted.device_id, DEVICE_ID);
    assert_eq!(persisted.body.position.event_id.as_str(), EVENT_ID);
}

#[test]
fn local_state_store_persists_canonical_read_cursor_outcome() {
    let path = temp_state_path("read-cursor-outcome");
    let mut store = LocalStateStore::with_path(path.clone());
    let outcome = arkret_sdk::ReadCursorMarker {
        winner_sequence: 1,
        realm_id: arkret_sdk::RealmId::new("ak:realm:AV56KkeEaMSR4caEiVYFp1MtJk3sQ_Zn0VETrzEWQlU3")
            .unwrap(),
        endpoint: arkret_sdk::EndpointId::Device {
            device_id: arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001")
                .unwrap(),
        },
        read_scope: read_scope_for_cursor(
            "ak:realm:AV56KkeEaMSR4caEiVYFp1MtJk3sQ_Zn0VETrzEWQlU3",
            None,
        ),
        position: ReadCursorPosition {
            event_id: arkret_sdk::EventId::new(
                "ak:event:AapALysveT_m0ubp6kTGkXSK9371_ilR-kAJwNFmxyjr",
            )
            .unwrap(),
            hlc: arkret_sdk::Hlc::new("019641370000-0001-deadbeef").unwrap(),
        },
        updated_at: "2026-07-30T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap(),
    };

    let actor = crate::mls_api_helpers::local_account_actor_id("did:web:alice.example").unwrap();
    let mut stale = outcome.clone();
    let mut outcome = outcome;
    outcome.winner_sequence = 2;
    store
        .apply_read_cursor_outcome((actor.clone(), outcome.clone()))
        .unwrap();
    assert_eq!(
        store
            .apply_read_cursor_outcome((actor.clone(), stale.clone()))
            .unwrap()
            .winner_sequence,
        2
    );
    stale.winner_sequence = 2;
    stale.updated_at = "2026-07-30T01:00:00.000Z".parse().unwrap();
    assert!(store.apply_read_cursor_outcome((actor, stale)).is_err());
    assert!(store.read_cursor_refresh_requested);
    store
        .apply_read_cursor_outcome((
            crate::mls_api_helpers::local_account_actor_id("did:web:alice.example").unwrap(),
            outcome,
        ))
        .unwrap();

    let reader = LocalStateStore::with_path(path);
    let persisted = read_cursor_for(
        &reader,
        "ak:realm:AV56KkeEaMSR4caEiVYFp1MtJk3sQ_Zn0VETrzEWQlU3",
        None,
    )
    .expect("canonical read cursor outcome persisted");
    assert_eq!(
        persisted.body.position.event_id.as_str(),
        "ak:event:AapALysveT_m0ubp6kTGkXSK9371_ilR-kAJwNFmxyjr"
    );
    assert_eq!(
        persisted.updated_at.format_rfc3339(false),
        "2026-07-30T00:00:00+00:00"
    );
}

fn journal_message(
    store: &mut LocalStateStore,
    device_message: arkret_sdk::DeviceMessageEnvelope,
) -> Result<usize, crate::state::RecipientJournalError> {
    store.ingest_recipient_deliveries(&[
        arkret_models_kernel::device_messages::RecipientDelivery::DeviceMessage { device_message },
    ])
}

fn bind_cursor_session(store: &mut LocalStateStore) {
    store.switch_test_account("did:web:alice.example");
    let account_id = store.active_authority().unwrap();
    store.set_session_grant(Some(PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "grant.jwt",
        ),
        session_private_key_pem: "PEM".to_owned(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            account_id.station_id.clone(),
        ),
        audience_id: account_id.station_id.clone(),
        granted_scope: Vec::new(),
        account_id,
        device_id: arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
            .unwrap(),
        station_url: url::Url::parse("https://test-server.example").unwrap(),
        grant_expires_at: None,
        stored_at: arkret_canonical::Timestamp::now(),
        pending_refresh: None,
    }));
}

#[test]
fn local_state_store_ingests_read_cursor_update_to_device() {
    let path = temp_state_path("read-cursor-update");
    let mut store = LocalStateStore::with_path(path.clone());
    bind_cursor_session(&mut store);
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1"
            .parse()
            .unwrap(),
    };
    let head = arkret_sdk::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: 6,
        commit_id: arkret_wire::StreamCommitId::from_digest([6; 32]),
    };
    store
        .stage_stream_isolation(&[(stream, head.clone())].into())
        .unwrap();
    let message: arkret_sdk::DeviceMessageEnvelope = serde_json::from_value(serde_json::json!({
        "device_message_id": "ak:device_message:01904100-0000-7000-8000-000000000005",
        "kind": "ak.read_cursor.update",
        "sender_station_id": "ak:did_core:web:test-server.example",
        "recipient_account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:test-server.example"
        },
        "recipient_device_id": "ak:device:01904100-0000-7000-8000-000000000001",
        "sent_at": "2026-06-24T00:00:00.000Z",
        "expires_at": "2099-06-25T00:00:00.000Z",
        "content": {
            "schema": "ak.schema.read_cursor_update.v1",
            "actor_id": {"kind":"account","account_id":{
                "principal_id":"ak:did_core:web:alice.example",
                "station_id":"ak:did_core:web:test-server.example"
            }},
            "endpoint": {"kind":"device","device_id": "ak:device:01904100-0000-7000-8000-000000000001"},
            "realm_id": "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
            "read_scope": {
                "kind": "strand",
                "container_ref": "ak:strand:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy",
                "track_name": "discussion"
            },
            "position": {
                "event_id": "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM",
                "hlc": "019041000000-0001-deadbeef"
            },
            "winner_sequence": "1",
            "updated_at": "2026-06-24T00:00:00.000Z"
        }
    }))
    .unwrap();
    let page = [
        arkret_models_kernel::device_messages::RecipientDelivery::DeviceMessage {
            device_message: message.clone(),
        },
    ];
    assert_eq!(store.ingest_recipient_page(&page).unwrap(), (0, vec![]));
    assert!(store.has_quarantined_deliveries());
    assert!(store.to_device_inbox().is_empty());
    let mut reopened = LocalStateStore::with_path(path.clone());
    reopened.ensure_cached_loaded();
    assert!(reopened.has_quarantined_deliveries());
    assert_eq!(reopened.ingest_recipient_page(&page).unwrap(), (0, vec![]));
    reopened.resolve_stream_isolation(&head).unwrap();
    assert!(!reopened.has_quarantined_deliveries());
    assert_eq!(reopened.ingest_recipient_page(&page).unwrap(), (0, vec![0]));
    assert_eq!(journal_message(&mut reopened, message).unwrap(), 0);
    assert_eq!(reopened.to_device_inbox().len(), 1);
    reopened.flush().unwrap();

    let reader = LocalStateStore::with_path(path);
    let marker = read_cursor_for(
        &reader,
        "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
        Some("ak:strand:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy"),
    )
    .expect("read cursor update persisted");
    assert_eq!(marker.winner_sequence, 1);
    assert_eq!(
        marker.body.position.event_id.as_str(),
        "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM"
    );
}

#[test]
fn local_state_store_accepts_server_read_cursor_winner_with_lower_hlc() {
    let path = temp_state_path("read-cursor-server-winner");
    let mut store = LocalStateStore::with_path(path.clone());
    bind_cursor_session(&mut store);
    let envelope = |message_suffix: &str, event_suffix: &str, hlc: &str, sent_at: &str| {
        let event_seed = u8::from_str_radix(&event_suffix[event_suffix.len() - 2..], 16).unwrap();
        let event_id = arkret_sdk::EventId::from_digest(
            arkret_sdk::canonical::DigestSuite::Sha256,
            [event_seed; 32],
        );
        serde_json::from_value(serde_json::json!({
            "device_message_id": format!(
                "ak:device_message:01904100-0000-7000-8000-{message_suffix}"
            ),
            "kind": "ak.read_cursor.update",
            "sender_station_id": "ak:did_core:web:test-server.example",
            "recipient_account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:test-server.example"
            },
            "recipient_device_id": "ak:device:01904100-0000-7000-8000-000000000001",
            "sent_at": sent_at,
            "expires_at": "2099-06-25T00:00:00.000Z",
            "content": {
                "schema": "ak.schema.read_cursor_update.v1",
                "actor_id": {"kind":"account","account_id":{
                    "principal_id":"ak:did_core:web:alice.example",
                    "station_id":"ak:did_core:web:test-server.example"
                }},
                "endpoint": {"kind":"device","device_id": "ak:device:01904100-0000-7000-8000-000000000001"},
                "realm_id": "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
                "read_scope": {
                    "kind": "strand",
                    "container_ref": "ak:strand:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy",
                    "track_name": "discussion"
                },
                "position": {
                    "event_id": event_id,
                    "hlc": hlc
                },
                "winner_sequence": event_seed.to_string(),
                "updated_at": sent_at
            }
        }))
        .unwrap()
    };
    let locally_known = envelope(
        "000000000006",
        "000000000004",
        "019041000000-0002-deadbeef",
        "2026-06-24T00:00:00.000Z",
    );
    let canonical_server_winner = envelope(
        "000000000007",
        "000000000005",
        "019041000000-0001-deadbeef",
        "2026-06-24T00:00:01.000Z",
    );
    let canonical_server_event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [5; 32]);

    assert_eq!(journal_message(&mut store, locally_known).unwrap(), 1);
    assert_eq!(
        journal_message(&mut store, canonical_server_winner).unwrap(),
        1
    );

    let reader = LocalStateStore::with_path(path);
    let marker = read_cursor_for(
        &reader,
        "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
        Some("ak:strand:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy"),
    )
    .expect("canonical server read cursor persisted");
    assert_eq!(
        marker.body.position.event_id.as_str(),
        canonical_server_event_id.as_str()
    );
    assert_eq!(
        marker.body.position.hlc.as_str(),
        "019041000000-0001-deadbeef"
    );
}

#[test]
fn local_state_store_durably_deduplicates_device_message_envelopes() {
    let path = temp_state_path("device-message-dedup");
    let message: arkret_sdk::DeviceMessageEnvelope = serde_json::from_value(serde_json::json!({
    "device_message_id": "ak:device_message:0196419b-0000-7000-8000-000000000071",
    "kind": "ak.secret.request",
    "sender_account_id": {
        "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
        "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
    },
    "sender_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
    "recipient_account_id": {
        "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
        "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
    },
    "recipient_device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
    "sent_at": "2026-07-17T00:00:00.000Z",
    "expires_at": "2099-07-17T00:10:00.000Z",
    "content": {
        "request_id": "txn-device-message-dedup",
        "secret_key": "example_mls_account_secret",
        "from_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
        "recipient_hpke_public_key": "9CKz3Ai9iQz0kHhZcH0H2jqvS-LcQ0YjvKq3aH9mQ0U"
    }
    }))
    .unwrap();

    let mut writer = LocalStateStore::with_path(path.clone());
    assert_eq!(journal_message(&mut writer, message.clone()).unwrap(), 1);
    assert_eq!(journal_message(&mut writer, message.clone()).unwrap(), 0);
    assert_eq!(writer.to_device_inbox().len(), 1);
    assert_eq!(writer.load().to_device_receipts.len(), 1);
    let mut reopened = LocalStateStore::with_path(path);
    assert_eq!(journal_message(&mut reopened, message).unwrap(), 0);
    assert_eq!(reopened.to_device_inbox().len(), 1);

    let conflicting: arkret_sdk::DeviceMessageEnvelope =
        serde_json::from_value(serde_json::json!({
        "device_message_id": "ak:device_message:0196419b-0000-7000-8000-000000000071",
        "kind": "ak.secret.request",
        "sender_account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
            "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
        },
        "sender_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
        "recipient_account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
            "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
        },
        "recipient_device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
        "sent_at": "2026-07-17T00:00:00.000Z",
        "expires_at": "2099-07-17T00:10:00.000Z",
        "content": {
            "request_id": "txn-device-message-conflict",
            "secret_key": "example_mls_account_secret",
            "from_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
            "recipient_hpke_public_key": "F1Nn6Pq8RtVwXyZ0aBcDeFgHiJkLmNoPqRsTuVwXyZ0"
        }
        }))
        .unwrap();
    assert!(matches!(
        journal_message(&mut reopened, conflicting),
        Err(crate::state::RecipientJournalError::Conflict(_))
    ));
    assert!(reopened.persist_error().is_none());
    assert_eq!(reopened.to_device_inbox().len(), 1);
}

#[test]
fn corrupt_account_records_are_retained_without_being_replaced_by_defaults() {
    let path = temp_state_path("corrupt-account-records");
    let mut store = LocalStateStore::with_path(&path);
    let backend = store.account_record_backend().unwrap();
    let root = account_store::root_key(ANONYMOUS_ACCOUNT_NAMESPACE);
    backend
        .apply_checked_sync(None, vec![], vec![(root.clone(), b"{truncated".to_vec())])
        .unwrap();
    let original = backend.get_raw_sync(&root).unwrap();
    assert_eq!(store.load(), ClientLocalState::default());
    store.save(ClientLocalState::default());
    assert_eq!(backend.get_raw_sync(&root).unwrap(), original);
    let error = store.persist_error().expect("corruption remains visible");
    assert!(
        error.contains("refusing to persist account state")
            && error.contains(ANONYMOUS_ACCOUNT_NAMESPACE),
        "{error}"
    );
}

#[test]
fn incompatible_active_account_can_be_left_without_overwriting_its_checkpoint() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("leave-quarantine");
    let mut writer = LocalStateStore::with_path(&path);
    writer.switch_test_account("did:web:bob.example");
    writer.save_sync_cursor("bob");
    writer.switch_test_account("did:web:alice.example");
    let root = account_store::root_key(&writer.effective_account_key());
    let backend = writer.account_record_backend().unwrap();
    backend
        .apply_checked_sync(None, vec![], vec![(root.clone(), b"{}".to_vec())])
        .unwrap();
    let original = backend.get_raw_sync(&root).unwrap();

    let mut store = LocalStateStore::with_path(&path);
    store.load();
    assert!(store.active_account_quarantined().unwrap());
    assert!(store.begin_durable_flush().is_err());
    store.begin_test_pending_login("ak:device:019f0000-0000-7000-8000-000000000001", None);
    assert!(store.persist_error().is_none());
    assert!(store.pending_login().is_some());
    let bob =
        test_account_context(&arkret_sdk::Did::new("did:web:bob.example".to_owned()).unwrap());
    store.switch_saved_account(&bob).unwrap();
    assert_eq!(store.load().sync_cursor.as_deref(), Some("bob"));
    assert_eq!(backend.get_raw_sync(&root).unwrap(), original);
}

#[test]
fn fresh_login_keeps_unreadable_retained_records_and_fences_the_old_callback() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("unreadable-retained-login");
    let mut store = LocalStateStore::with_path(&path);
    assert!(store.switch_test_account("did:web:alice.example"));
    store.save_sync_cursor("sx:alice");
    let root = account_store::root_key(&store.effective_account_key());
    let backend = store.account_record_backend().unwrap();
    let old = crate::config::new_device_id();
    store.begin_test_pending_login(&old, None);
    store.bind_login_redirect(&old, "old".into()).unwrap();
    let damaged = b"{truncated".to_vec();
    backend
        .apply_checked_sync(None, vec![], vec![(root.clone(), damaged)])
        .unwrap();
    let original = backend.get_raw_sync(&root).unwrap().unwrap();
    assert!(store.retained_account_state().is_err());

    let fresh = arkret_sdk::DeviceId::new(crate::config::new_device_id()).unwrap();
    store.begin_account_switch_login(&fresh).unwrap();
    store
        .bind_login_redirect(fresh.as_str(), "new".into())
        .unwrap();
    let reopened = LocalStateStore::with_path(&path);
    assert!(reopened.owns_login_redirect(fresh.as_str(), "new"));
    assert!(!reopened.owns_login_redirect(&old, "old"));
    assert!(reopened.retained_account_state().is_err());
    assert_eq!(backend.get_raw_sync(&root).unwrap(), Some(original));
}

#[test]
fn fresh_pending_login_preserves_a_quarantined_anonymous_incarnation() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("fresh-login-quarantine");
    let mut writer = LocalStateStore::with_path(&path);
    writer.save_sync_cursor("retained-old-cursor");
    let backend = writer.account_record_backend().unwrap();
    let root = account_store::root_key(ANONYMOUS_ACCOUNT_NAMESPACE);
    backend
        .apply_checked_sync(None, vec![], vec![(root.clone(), b"{truncated".to_vec())])
        .unwrap();
    let original = backend.get_raw_sync(&root).unwrap().unwrap();
    let mut store = LocalStateStore::with_path(&path);
    assert_eq!(store.load(), ClientLocalState::default());
    store.begin_test_pending_login(
        "ak:device:019f0000-0000-7000-8000-000000000001",
        Some("fresh-jkt"),
    );
    assert!(
        store.persist_error().is_none(),
        "{:?}",
        store.persist_error()
    );
    store.save_sync_cursor("sx:fresh-anonymous");
    assert!(store.persist_error().is_none());
    let reopened = LocalStateStore::with_path(&path);
    assert_eq!(
        reopened.load().sync_cursor.as_deref(),
        Some("sx:fresh-anonymous")
    );
    let diagnostics = backend
        .scan_sync(
            &format!(
                "{}accounts/anonymous/quarantine/",
                current_index::CURRENT_PREFIX
            ),
            None,
            100,
        )
        .unwrap();
    assert_eq!(diagnostics.len(), 1);
    let preserved: serde_json::Value = serde_json::from_slice(&diagnostics[0].1).unwrap();
    assert_eq!(preserved["ciphertext"], hex::encode(original));
    let retained = backend
        .scan_sync(
            &format!(
                "{}accounts/anonymous/incarnations/",
                current_index::CURRENT_PREFIX
            ),
            None,
            100,
        )
        .unwrap();
    assert!(
        retained.len() > 3,
        "old incarnation recovery records must remain intact"
    );
}

#[test]
fn local_state_store_keeps_thread_read_cursors_separate() {
    let path = temp_state_path("thread-read-cursor");
    let mut store = LocalStateStore::with_path(path);
    const REALM_ID: &str = "ak:realm:AYzH43fmsgS6dn7noiHeYxAKUUdkhaJBnOGaWvu3MlBC";
    const TOPIC_EVENT_ID: &str = "ak:event:AUJCoQiXEV11T2wYGgq5vjXcfFcLnKQHPCp3GyzHYTDe";
    const THREAD_ID: &str = "ak:thread:01964137-0000-7000-8000-000000000031";
    const THREAD_EVENT_ID: &str = "ak:event:AXSojayi5PgA26VxFw98EsOKL49Nzr4Vvr9LPxdqgzZP";
    let topic_marker = store
        .build_read_cursor_candidate_for_test(
            "did:web:alice.example",
            "ak:device:01964137-0000-7000-8000-000000000001",
            REALM_ID,
            None,
            TOPIC_EVENT_ID,
        )
        .unwrap();
    store.seed_read_cursor_projection(topic_marker).unwrap();
    let thread_marker = store
        .build_read_cursor_candidate_for_test(
            "did:web:alice.example",
            "ak:device:01964137-0000-7000-8000-000000000001",
            REALM_ID,
            Some(THREAD_ID.to_owned()),
            THREAD_EVENT_ID,
        )
        .unwrap();
    store.seed_read_cursor_projection(thread_marker).unwrap();

    assert_eq!(
        read_cursor_for(&store, REALM_ID, None)
            .expect("topic marker")
            .body
            .position
            .event_id
            .as_str(),
        TOPIC_EVENT_ID
    );
    assert_eq!(
        read_cursor_for(&store, REALM_ID, Some(THREAD_ID))
            .expect("thread marker")
            .body
            .position
            .event_id
            .as_str(),
        THREAD_EVENT_ID
    );
}

#[tokio::test]
async fn local_state_store_persists_push_registration_state() {
    let path = temp_state_path("push-registration");
    let mut store = LocalStateStore::with_path(path.clone());
    store
        .replace_push_registration(
            &None,
            Some(PushRegistrationState {
                revision: 1,
                account_id: None,
                push_registration_handle: Some(
                    arkret_wire::OpaqueLocalId::new("push:local").unwrap(),
                ),
                device_id: "dev_inkson".to_owned(),
                platform: Some("desktop".to_owned()),
                app_id: Some("inkson".to_owned()),
                push_gateway: "https://push.example/_arkret/edge/push/notify".to_owned(),
                push_key_hash: "sha256:abc".to_owned(),
                push_key_preview: "desktop:<redacted,len=5>".to_owned(),
                registered_at: Some("2026-04-29T00:00:00.000Z".to_owned()),
                expires_at: None,
                last_success_at: Some("2026-04-29T00:00:00.000Z".to_owned()),
            }),
        )
        .unwrap()
        .wait()
        .await
        .unwrap();

    let mut reader = LocalStateStore::with_path(path.clone());
    let state = reader.push_registration().expect("push registration");
    assert_eq!(
        state.push_registration_handle.as_deref(),
        Some("push:local")
    );
    assert_eq!(state.device_id, "dev_inkson");

    assert!(reader.replace_push_registration(&None, None).is_err());
    reader
        .replace_push_registration(&Some(state), None)
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(
        LocalStateStore::with_path(path)
            .push_registration()
            .is_none()
    );
    assert!(reader.push_registration().is_none());
}

#[test]
fn dpop_device_key_uses_secure_key_store() {
    use crate::secure_key_store::{MemorySecureKeyStore, SecureKeyStore};
    // The secure-store write/read path resolves the user namespace through
    // the process-global device-seed scope; hold the guard so a parallel
    // test cannot clear or re-point that scope mid-test.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("dpop-secure-store");
    let mut store = LocalStateStore::with_path(path);
    let secure = MemorySecureKeyStore::default();
    let user_store = crate::secure_key_store::UserLocalStore::new(
        test_authority("did:web:alice.example"),
        test_device_id(),
    )
    .unwrap();
    user_store.activate();
    let record = DpopDeviceKeyRecord {
        seed_b64: "seed-material".to_owned(),
        jkt: "jkt-1".to_owned(),
        created_at: arkret_canonical::Timestamp::now(),
    };

    let public_record = store
        .set_dpop_device_key_with_secure_store(Some(record.clone()), &secure)
        .expect("store dpop key")
        .expect("public record");
    assert_eq!(public_record.jkt, "jkt-1");
    assert!(public_record.seed_b64.is_empty());
    assert!(store.dpop_device_key().unwrap().seed_b64.is_empty());

    let secure_json = secure
        .get_secret(&user_store.secret_key(LocalStateStore::SECURE_DPOP_DEVICE_KEY))
        .expect("read secure dpop")
        .expect("secure dpop present");
    assert!(secure_json.contains("seed-material"));

    let loaded = store
        .load_dpop_device_key_with_secure_store(&secure)
        .expect("load dpop key")
        .expect("dpop key present");
    assert_eq!(loaded, record);

    store
        .set_dpop_device_key_with_secure_store(None, &secure)
        .expect("clear dpop key");
    assert!(store.dpop_device_key().is_none());
    assert!(
        secure
            .get_secret(&user_store.secret_key(LocalStateStore::SECURE_DPOP_DEVICE_KEY))
            .expect("read secure dpop after clear")
            .is_none()
    );
}

#[test]
fn clear_account_scoped_preserves_device_level_and_session_grant_state() {
    let path = temp_state_path("clear-account");
    let mut store = LocalStateStore::with_path(path);
    // Account-scoped projections.
    store.save_sync_cursor("sx:before");
    store.save_realm_tree_projection("ak:space:a", serde_json::json!({}));
    store.save_plain_local_data("theme", "night");
    store.ensure_cached_loaded();
    store.cached.saved_account_data.insert(
        "ak.saved_item.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".to_owned(),
        serde_json::json!({ "kind": "saved_item" }),
    );
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let secure = crate::secure_key_store::MemorySecureKeyStore::new();
    let user = crate::secure_key_store::UserLocalStore::new(
        test_authority("did:web:alice.example"),
        test_device_id(),
    )
    .unwrap();
    user.activate();
    let identity = store
        .ensure_local_identity_with_secure_store(&secure)
        .unwrap();
    let grant = PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "alice.grant",
        ),
        session_private_key_pem: "pem".to_owned(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        granted_scope: Vec::new(),
        account_id: arkret_sdk::AccountId::new(
            crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        device_id: arkret_sdk::DeviceId::new(
            "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
        )
        .unwrap(),
        station_url: url::Url::parse("https://principal.example").unwrap(),
        grant_expires_at: None,
        stored_at: arkret_canonical::Timestamp::now(),
        pending_refresh: None,
    };
    store.set_session_grant(Some(grant.clone()));

    store.clear_account_scoped();

    let state = store.load();
    assert!(state.sync_cursor.is_none(), "sync cursor should be wiped");
    assert!(
        state.realm_tree_projections.is_empty(),
        "projections should be wiped"
    );
    assert!(
        state.saved_account_data.is_empty(),
        "saved account_data staging should be wiped"
    );
    assert!(
        state.plain_local_data.is_empty(),
        "plain_local_data is account-scoped and should be wiped"
    );
    assert_eq!(
        store
            .ensure_local_identity_with_secure_store(&secure)
            .unwrap(),
        identity
    );
    assert_eq!(state.session_grant.as_ref(), Some(&grant));
}

#[test]
fn production_persist_policy_strips_session_credentials_from_account_state() {
    let state = ClientLocalState {
        sync_cursor: Some("ak:cursor:safe".to_owned()),
        session_grant: Some(PersistedSessionGrant {
            session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
                "secret.grant.jwt",
            ),
            session_private_key_pem: "secret-session-private-key".to_owned(),
            grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            audience_id: arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            granted_scope: Vec::new(),
            account_id: arkret_sdk::AccountId::new(
                crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            device_id: arkret_sdk::DeviceId::new(
                "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
            )
            .unwrap(),
            station_url: url::Url::parse("https://principal.example").unwrap(),
            grant_expires_at: None,
            stored_at: arkret_canonical::Timestamp::now(),
            pending_refresh: None,
        }),
        ..Default::default()
    };

    let persisted = e2ee_safe_persist_state_with_policy(&state, true);
    let json = serde_json::to_string(&persisted).unwrap();
    assert!(persisted.session_grant.is_none());
    assert_eq!(persisted.sync_cursor.as_deref(), Some("ak:cursor:safe"));
    assert!(!json.contains("secret.grant.jwt"));
    assert!(!json.contains("secret-session-private-key"));
}

#[test]
fn account_switch_isolates_authority_namespaces() {
    let path = temp_state_path("adopt-account-scope");
    let mut store = LocalStateStore::with_path(path);

    // Establish alice as the active account with a grant + cursor + projection.
    assert!(
        store.switch_test_account("did:web:alice.example"),
        "first adopt (no active account) switches and reports a change"
    );
    assert_eq!(
        store.active_principal_id().as_deref(),
        Some("ak:did_core:web:alice.example")
    );
    store.save_sync_cursor("sx:alice");
    store.save_realm_tree_projection("ak:space:a", serde_json::json!({}));
    store.set_session_grant(Some(PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "alice.grant",
        ),
        session_private_key_pem: "pem".to_owned(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        granted_scope: Vec::new(),
        account_id: arkret_sdk::AccountId::new(
            crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        device_id: arkret_sdk::DeviceId::new(
            "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
        )
        .unwrap(),
        station_url: url::Url::parse("https://principal.example").unwrap(),
        grant_expires_at: None,
        stored_at: arkret_canonical::Timestamp::now(),
        pending_refresh: None,
    }));

    // Re-adopting the same actor is a no-op and keeps alice's state.
    assert!(!store.switch_test_account("did:web:alice.example"));
    assert_eq!(store.load().sync_cursor.as_deref(), Some("sx:alice"));
    assert!(store.load().session_grant.is_some());

    // Switching to a different identity loads bob's OWN (empty) entry — alice's
    // grant/cursor/projection live in a separate key and can never leak into
    // bob's session.
    assert!(store.switch_test_account("did:web:bob.example"));
    let state = store.load();
    assert!(
        state.sync_cursor.is_none(),
        "bob's fresh entry has no cursor"
    );
    assert!(
        state.realm_tree_projections.is_empty(),
        "bob's fresh entry has no projections"
    );
    assert!(
        state.session_grant.is_none(),
        "alice's grant must not appear in bob's entry"
    );
    assert_eq!(
        store.active_principal_id().as_deref(),
        Some("ak:did_core:web:bob.example"),
        "active account points at the new identity"
    );

    assert!(!store.switch_test_account("did:web:alice.example"));
    assert_eq!(store.load().sync_cursor.as_deref(), Some("sx:alice"));
    assert!(
        store.load().session_grant.is_some(),
        "alice's grant survives a round-trip through bob"
    );
}

#[test]
fn per_account_entries_persist_independently_across_store_instances() {
    let path = temp_state_path("per-account-persist");
    {
        let mut store = LocalStateStore::with_path(path.clone());
        store.switch_test_account("did:web:alice.example");
        store.save_sync_cursor("sx:alice");
        store.switch_test_account("did:web:bob.example");
        store.save_sync_cursor("sx:bob");
        // Bob is the active account at flush time.
    }
    // A fresh store reloads the persisted active account (bob) + index.
    let reader = LocalStateStore::with_path(path.clone());
    assert_eq!(
        reader.active_principal_id().as_deref(),
        Some("ak:did_core:web:bob.example")
    );
    assert_eq!(reader.load().sync_cursor.as_deref(), Some("sx:bob"));
    // Switching back to alice reads alice's OWN persisted entry, untouched.
    let mut reader = reader;
    reader.switch_test_account("did:web:alice.example");
    assert_eq!(reader.load().sync_cursor.as_deref(), Some("sx:alice"));
}

#[test]
fn stale_store_instance_cannot_flush_previous_account_into_new_account() {
    let path = temp_state_path("stale-instance-account-fence");
    let facebook = "ak:realm:Abs3Q1pCqMmpdkCB57E6rKcrsHG2Xc8YeTBUR3YVG7ld";

    let mut stale = LocalStateStore::with_path(path.clone());
    stale.switch_test_account("did:web:alice.example");
    stale.save_realm_tree_projection(
        facebook,
        serde_json::json!({"summary": {"name": "Facebook"}}),
    );

    // A second live store instance changes the shared root to Bob. This models
    // a late async task that still retains Alice's in-memory cache after account
    // registration/switch completed elsewhere.
    let mut switcher = LocalStateStore::with_path(path.clone());
    switcher.switch_test_account("did:web:bob.example");
    switcher.save_sync_cursor("sx:bob");

    let error = stale
        .flush()
        .expect_err("a stale cache scope must never write into the active account");
    assert!(error.to_string().contains("refusing cross-account"));
    assert!(
        stale.load().realm_tree_projections.is_empty(),
        "reads from a stale instance must resolve the active account, not expose Alice"
    );

    let reader = LocalStateStore::with_path(path);
    assert_eq!(reader.load().sync_cursor.as_deref(), Some("sx:bob"));
    assert!(
        !reader.load().realm_tree_projections.contains_key(facebook),
        "Alice's Facebook realm must not be persisted under Bob"
    );
}

#[test]
fn active_account_match_uses_exact_authority_while_resolution_relocates() {
    let path = temp_state_path("active-account-core-id");
    let mut store = LocalStateStore::with_path(path);
    store.switch_test_account("did:webvh:zSameScid:old.example:users:alice");

    let same = arkret_sdk::DidCoreId::new("ak:did_core:webvh:zSameScid".to_owned()).unwrap();
    let other = arkret_sdk::DidCoreId::new("ak:did_core:webvh:zOtherScid".to_owned()).unwrap();
    assert!(store.active_account_matches(&same));
    assert!(!store.active_account_matches(&other));
}

#[test]
fn did_relocation_reuses_the_same_authority_local_state() {
    let path = temp_state_path("same-core-local-state");
    let mut store = LocalStateStore::with_path(path);
    store.switch_test_account("did:webvh:zSameScid:old.example:users:alice");
    store.save_sync_cursor("sx:before-resolution-update");
    store.save_realm_tree_projection(
        "ak:realm:ASameCoreRealm11111111111111111111111111111111111",
        serde_json::json!({"summary": {"name": "same identity"}}),
    );

    store.switch_test_account("did:webvh:zSameScid:new.example:people:alice");
    assert_eq!(
        store.load().sync_cursor.as_deref(),
        Some("sx:before-resolution-update")
    );
    assert_eq!(store.load().realm_tree_projections.len(), 1);
}

#[test]
fn same_principal_core_on_different_servers_uses_distinct_local_state() {
    let path = temp_state_path("same-core-different-authority-server");
    let mut store = LocalStateStore::with_path(path);
    let principal = "ak:did_core:webvh:zSamePrincipal";
    let authority_a = test_authority_at_server(principal, "ak:did_core:webvh:zServerA");
    let authority_b = test_authority_at_server(principal, "ak:did_core:webvh:zServerB");

    let did =
        arkret_sdk::Did::new("did:webvh:zSamePrincipal:principal.example:users:alice".to_owned())
            .unwrap();
    let account_a = super::test_account_context_for_authority(&did, authority_a.clone());
    let account_b = super::test_account_context_for_authority(&did, authority_b.clone());
    assert!(store.switch_active_account(&account_a).unwrap());
    store.save_sync_cursor("sx:authority-a");

    assert!(store.switch_active_account(&account_b).unwrap());
    assert!(store.load().sync_cursor.is_none());
    store.save_sync_cursor("sx:authority-b");

    assert!(store.switch_active_account(&account_a).unwrap());
    assert_eq!(store.load().sync_cursor.as_deref(), Some("sx:authority-a"));
}

#[test]
fn accepted_context_promotion_keeps_pending_device_for_new_account() {
    // begin/accepted-context promotion mutate the process-global pending-login id.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("pending-new");
    let mut store = LocalStateStore::with_path(path);
    store.begin_test_pending_login(
        "ak:device:01964137-0000-7000-8000-000000000009",
        Some("jkt-new"),
    );
    assert!(store.pending_login().is_some());

    // A DID never seen on this browser is a new account.
    let newcomer = arkret_sdk::Did::new("did:web:newcomer.example".to_owned()).unwrap();
    let is_new = store.promote_accepted_context_for_test(&newcomer);
    assert!(is_new, "an unknown DID adopts as a new account");
    assert!(store.pending_login().is_none(), "pending is cleared");
    assert_eq!(
        store.active_principal_id().as_deref(),
        Some("ak:did_core:web:newcomer.example")
    );
}

#[test]
fn pending_login_clears_the_previous_accounts_process_signer() {
    // begin_pending_login mutates the process-global pending-login id; the
    // seed-scope guard comes first, matching the crate-wide lock order.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let _signer_guard = crate::event_signer::ActiveSignerTestGuard::replace(None);
    crate::event_signer::activate_device_signer_from_seed_for_device(
        [3; 32],
        None,
        Some("ak:device:019f0000-0000-7000-8000-000000000099"),
    )
    .unwrap();
    assert!(crate::event_signer::active_signer().is_some());
    let path = temp_state_path("pending-clears-process-signer");
    let mut store = LocalStateStore::with_path(path);

    store.begin_test_pending_login("ak:device:019f0000-0000-7000-8000-000000000001", None);

    assert!(crate::event_signer::active_signer().is_none());
}

#[test]
fn accepted_context_promotion_preserves_returning_account_entry() {
    // begin/accepted-context promotion mutate the process-global pending-login id.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("pending-returning");
    let mut store = LocalStateStore::with_path(path);
    // Alice already has a persisted entry on this browser.
    store.switch_test_account("did:web:alice.example");
    store.save_sync_cursor("sx:alice");
    // Sign out, then a fresh sign-in kicks off pending device material.
    store.begin_test_pending_login(
        "ak:device:019f0000-0000-7000-8000-000000000002",
        Some("jkt-fresh"),
    );
    assert!(
        store.active_principal_id().is_none(),
        "pending transaction must not expose an authenticated account"
    );
    assert!(
        store.load().sync_cursor.is_none(),
        "anonymous pre-DID state must not expose Alice's projections"
    );
    let alice = arkret_sdk::Did::new("did:web:alice.example".to_owned()).unwrap();
    let switched = store.promote_accepted_context_for_test(&alice);
    assert!(
        switched,
        "accepted returning context must leave the anonymous pending namespace"
    );
    assert!(store.pending_login().is_none());
    // Alice's own entry (with her cursor) is restored, not wiped. The
    // secure-store seed/device_id tuple was already re-homed before this root
    // marker is adopted.
    assert_eq!(store.load().sync_cursor.as_deref(), Some("sx:alice"));
}

#[test]
fn fresh_pending_login_never_moves_previous_account_onboarding_fields() {
    // begin/accepted-context promotion mutate the process-global pending-login id.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("pending-isolates-previous-onboarding");
    let mut store = LocalStateStore::with_path(path);
    store.switch_test_account("did:web:old.example");
    store.save_sync_cursor("sx:old");
    store.set_primary_handle("old-user");
    store.set_dpop_device_key(Some(DpopDeviceKeyRecord {
        seed_b64: "old-account-dpop-seed".to_owned(),
        jkt: "old-account-jkt".to_owned(),
        created_at: arkret_canonical::Timestamp::now(),
    }));
    let handoff = PendingAccountHandoff {
        station_url: "https://principal.example".to_owned(),
        gate_account_base_url: "https://auth.example/_arkret/gate/account".to_owned(),
        request_id: "ak:request:019f0000-0000-7000-8000-000000000099".to_owned(),
        oidc_state: None,
        account_handle: "new:auth.example".to_owned(),
        account_subject: Some(arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap()),
        holder_jkt: "holder-jkt".to_owned(),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:principal.example")
            .unwrap(),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        lease_id: Some("lease-new".to_owned()),
        lease_fence: Some(1),
        lease_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
        ),
        identity_creation_state: Some(arkret_sdk::IdentityCreationLeaseState::Active),
        reserved_identity: None,
        identity_abandonment: None,
        retry_after_ms: None,
        device_id: "ak:device:019f0000-0000-7000-8000-000000000099".to_owned(),
        trust_domain: "ak:trust_domain:auth.example".to_owned(),
        bound_principal_id: None,
        bound_pcr: None,
        bound_principal_did: None,
        bound_device_entry_state: None,
    };
    store
        .set_pending_account_handoff(Some(handoff.clone()))
        .unwrap();
    let recovery_key = crate::recovery_crypto::generate_recovery_key().unwrap();
    let checkpoint =
        crate::identity::principal_registration::prepare_registration_checkpoint_for_test(
            &handoff,
            &handoff.device_id,
            &recovery_key,
        )
        .unwrap();
    let previous_did = checkpoint.did.clone();
    store
        .set_pending_principal_registration(Some(checkpoint))
        .unwrap();

    store.begin_test_pending_login(&handoff.device_id, Some(&handoff.holder_jkt));

    assert!(store.active_principal_id().is_none());
    assert!(store.pending_account_handoff().is_none());
    assert!(store.pending_principal_registration().is_none());
    assert!(store.load().sync_cursor.is_none());
    assert!(
        store.dpop_device_key().is_none(),
        "anonymous registration must not expose the previous account's DPoP state"
    );
    assert!(
        store.load().primary_handle.is_empty(),
        "anonymous registration must not inherit the previous account's profile"
    );

    let newcomer = arkret_sdk::Did::new("did:web:new.example".to_owned()).unwrap();
    assert!(store.promote_accepted_context_for_test(&newcomer));
    assert!(store.load().sync_cursor.is_none());
    assert!(store.pending_account_handoff().is_none());
    assert!(store.pending_principal_registration().is_none());
    assert!(store.dpop_device_key().is_none());
    assert!(
        store
            .primary_handle_for_test_principal(newcomer.as_str())
            .is_none()
    );

    store.switch_test_account("did:web:old.example");
    assert_eq!(store.load().sync_cursor.as_deref(), Some("sx:old"));
    assert_eq!(
        store
            .primary_handle_for_principal_id("ak:did_core:web:old.example")
            .as_deref(),
        Some("old-user")
    );
    assert_eq!(
        store.dpop_device_key().as_ref().map(|key| key.jkt.as_str()),
        Some("old-account-jkt"),
        "starting another registration must preserve the old account in its own namespace"
    );
    assert_eq!(
        store
            .pending_account_handoff()
            .as_ref()
            .map(|pending| pending.request_id.as_str()),
        Some(handoff.request_id.as_str()),
        "fresh registration must leave the old account's handoff scoped to it"
    );
    assert_eq!(
        store
            .pending_principal_registration()
            .as_ref()
            .map(|pending| pending.did.as_str()),
        Some(previous_did.as_str()),
        "fresh registration must not expose the old identity draft anonymously"
    );
}

#[test]
fn accepted_context_promotion_moves_the_unfinished_handoff_with_its_registration() {
    // resume/accepted-context promotion mutate the process-global pending-login id.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("pending-onboarding-handoff");
    let mut store = LocalStateStore::with_path(path.clone());
    let device = "ak:device:019f0000-0000-7000-8000-000000000001";
    let typed_device = arkret_sdk::DeviceId::new(device.to_owned()).unwrap();
    let handoff = PendingAccountHandoff {
        station_url: "https://principal.example".to_owned(),
        gate_account_base_url: "https://auth.example/_arkret/gate/account".to_owned(),
        request_id: "ak:request:019f0000-0000-7000-8000-000000000000".to_owned(),
        oidc_state: None,
        account_handle: "alice:auth.example".to_owned(),
        account_subject: Some(arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap()),
        holder_jkt: "holder-jkt".to_owned(),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:principal.example")
            .unwrap(),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        lease_id: Some("lease-1".to_owned()),
        lease_fence: Some(1),
        lease_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
        ),
        identity_creation_state: Some(arkret_sdk::IdentityCreationLeaseState::Active),
        reserved_identity: None,
        identity_abandonment: None,
        retry_after_ms: None,
        device_id: device.to_owned(),
        trust_domain: "ak:trust_domain:auth.example".to_owned(),
        bound_principal_id: None,
        bound_pcr: None,
        bound_principal_did: None,
        bound_device_entry_state: None,
    };
    let recovery_key = crate::recovery_crypto::generate_recovery_key().unwrap();
    let checkpoint =
        crate::identity::principal_registration::prepare_registration_checkpoint_for_test(
            &handoff,
            device,
            &recovery_key,
        )
        .unwrap();
    let did = checkpoint.did.clone();

    store
        .set_pending_account_handoff(Some(handoff.clone()))
        .unwrap();
    store
        .set_pending_principal_registration(Some(checkpoint))
        .unwrap();

    let reloaded = LocalStateStore::with_path(path);
    assert_eq!(
        reloaded
            .pending_principal_registration()
            .as_ref()
            .map(|pending| pending.did.as_str()),
        Some(did.as_str()),
        "a persisted PCR genesis unit must round-trip without emitting forbidden empty refs"
    );
    assert!(!store.can_resume_pending_login(&typed_device));
    let dpop_jkt = "resume-holder-jkt".to_owned();
    store.set_dpop_device_key(Some(DpopDeviceKeyRecord {
        seed_b64: "test-seed".to_owned(),
        jkt: dpop_jkt.clone(),
        created_at: arkret_canonical::Timestamp::now(),
    }));
    assert!(!store.can_resume_pending_login(&typed_device));
    let mut resumed_handoff = handoff.clone();
    resumed_handoff.holder_jkt = dpop_jkt;
    store
        .set_pending_account_handoff(Some(resumed_handoff))
        .unwrap();
    let other_device =
        arkret_sdk::DeviceId::new("ak:device:019f0000-0000-7000-8000-000000000099".to_owned())
            .unwrap();
    assert!(!store.can_resume_pending_login(&other_device));
    assert!(store.can_resume_pending_login(&typed_device));
    assert!(store.resume_pending_login(&typed_device));

    store.promote_accepted_context_for_test(&did);

    assert_eq!(
        store
            .pending_account_handoff()
            .as_ref()
            .map(|pending| pending.request_id.as_str()),
        Some(handoff.request_id.as_str())
    );
    assert_eq!(
        store
            .pending_principal_registration()
            .as_ref()
            .map(|pending| pending.did.as_str()),
        Some(did.as_str())
    );
}

#[test]
fn returning_login_clears_consumed_handoff_from_anonymous_namespace() {
    // begin/accepted-context promotion mutate the process-global pending-login id.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let path = temp_state_path("returning-login-clears-anonymous-handoff");
    let mut store = LocalStateStore::with_path(path);
    let principal = "did:web:alice.example";
    let device = "ak:device:019f0000-0000-7000-8000-000000000001";
    let typed_device = arkret_sdk::DeviceId::new(device.to_owned()).unwrap();
    store.switch_test_account(principal);
    store.begin_pending_login(&typed_device, Some("holder-jkt"));
    store
        .set_pending_account_handoff(Some(PendingAccountHandoff {
            station_url: "https://principal.example".to_owned(),
            gate_account_base_url: "https://auth.example/_arkret/gate/account".to_owned(),
            request_id: "ak:request:019f0000-0000-7000-8000-000000000123".to_owned(),
            oidc_state: Some("oidc-state".to_owned()),
            account_handle: "alice:auth.example".to_owned(),
            account_subject: Some(
                arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            ),
            holder_jkt: "holder-jkt".to_owned(),
            audience_id: arkret_sdk::DidCoreId::new(
                "ak:did_core:webvh:z6mkfixture:principal.example",
            )
            .unwrap(),
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
            lease_id: None,
            lease_fence: None,
            lease_expires_at: None,
            identity_creation_state: None,
            reserved_identity: None,
            identity_abandonment: None,
            retry_after_ms: None,
            device_id: device.to_owned(),
            trust_domain: "ak:trust_domain:auth.example".to_owned(),
            bound_principal_id: Some(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            ),
            bound_pcr: None,
            bound_principal_did: Some(arkret_sdk::Did::new(principal.to_owned()).unwrap()),
            bound_device_entry_state: Some(crate::state::BoundDeviceEntryState::NoReturningDevice),
        }))
        .unwrap();

    let principal_did = arkret_sdk::Did::new(principal.to_owned()).unwrap();
    assert!(store.promote_accepted_context_for_test(&principal_did));
    assert!(
        store.pending_account_handoff().is_some(),
        "handoff remains recoverable on the target account until completion commits"
    );
    store.set_pending_account_handoff(None).unwrap();

    store.switch_test_account("anonymous");
    assert!(
        store.pending_account_handoff().is_none(),
        "returning completion must remove the consumed checkpoint from anonymous storage"
    );
}
