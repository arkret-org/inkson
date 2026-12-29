use serde_json::json;

use super::*;
const REALM: &str = "ak:realm:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg";
const EVENT: &str = "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD";
fn frame(value: Value) -> AccountSubscribeFrame {
    serde_json::from_value(value).unwrap()
}
fn detail_baseline(snapshot: &str, cut: u64, complete: bool) -> Value {
    json!({
        "snapshot_cursor": snapshot,
        "cut_revision": cut,
        "coverage": {
            "realm_id": REALM,
            "stream_heads": [{
                "stream_ref": {"kind": "realm", "realm_id": REALM},
                "stream_position": cut,
                "commit_id": arkret_wire::StreamCommitId::from_digest([0x31; 32])
            }],
            "complete_for_authorized_streams": complete
        },
        "complete": complete
    })
}
fn store() -> LocalStateStore {
    LocalStateStore::with_path(std::env::temp_dir().join(format!(
            "inkson-demand-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn notification_baseline_resumes_after_restart_and_preserves_local_read() {
    let mut first = Box::new(store());
    let actor =
        arkret_sdk::ActorId::account(crate::test_support::authority("did:web:alice.example"));
    let id = arkret_sdk::derive_notification_projection_id(
        actor.as_account_id().unwrap(),
        &arkret_sdk::ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        &EVENT.parse().unwrap(),
        arkret_sdk::OrdinaryNotificationKind::Message,
    )
    .unwrap();
    let data = json!({"scope_ref":{"kind":"realm","realm_id":REALM},"source_event_id":EVENT,"notification_kind":"message",
                     "priority":"normal","created_at":"2026-09-10T10:00:00.000Z"});
    let row = json!({"id":id,"action":"upsert","data":data});
    let page = |items: Vec<Value>, complete: bool| {
        frame(json!({
            "kind":"delta","cursor":"ak:cursor:YQ","notifications":{"deltas":items},
            "baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["notifications"],
                        "completed_channels":if complete {json!(["notifications"])} else {json!([])}}
        }))
    };
    let joined = super::super::projection::notifications::JoinedRealmIds::default();
    first
        .apply_notification_frame(&page(vec![row.clone()], false), &actor, &joined)
        .unwrap();
    let before = first.cached.demand_sync.clone();
    let event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [42; 32]);
    let second = arkret_sdk::derive_notification_projection_id(
        actor.as_account_id().unwrap(),
        &arkret_sdk::ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        &event,
        arkret_sdk::OrdinaryNotificationKind::Message,
    )
    .unwrap();
    let mut another = row.clone();
    another["id"] = json!(second);
    another["data"]["source_event_id"] = json!(event);
    first
        .apply_notification_frame(&page(vec![another.clone()], false), &actor, &joined)
        .unwrap();
    let mut changes = super::super::account_items::Changes::default();
    first
        .cached
        .demand_sync
        .durable_changes(&before, &mut changes)
        .unwrap();
    assert_eq!(changes.0.len(), 1);
    assert_eq!(
        changes.0[0].path,
        [
            "demand_sync",
            "notification_baseline",
            "pending",
            "rows",
            second.as_str()
        ]
    );
    // A live deletion must survive restart and suppress a late frozen row.
    first
        .apply_notification_frame(
            &frame(json!({
                "kind":"delta","cursor":"ak:cursor:Yg","notifications":{"deltas":[
                    {"id":second,"action":"remove","data":{"reason_code":"source_removed"}}
                ]}
            })),
            &actor,
            &joined,
        )
        .unwrap();
    first.set_notification_read(id.to_string(), true);
    first.flush().unwrap();
    let path = first.path.clone();
    assert!(first.notification_projection().is_empty());
    drop(first);
    let mut reopened = Box::new(LocalStateStore::with_path(path));
    reopened
        .apply_notification_frame(&page(vec![another], true), &actor, &joined)
        .unwrap();
    assert_eq!(reopened.notification_projection().len(), 1);
    assert_eq!(
        reopened.notification_projection()[0].notification_id(),
        id.as_str()
    );
    let mut wrong = row;
    wrong["data"]["notification_kind"] = json!("mention");
    let live = |items: Vec<Value>| {
        frame(json!({
            "kind":"delta","cursor":"ak:cursor:Yg","notifications":{"deltas":items}
        }))
    };
    let remove = json!({"id":id,"action":"remove","data":{"reason_code":"source_removed"}});
    assert!(
        reopened
            .apply_notification_frame(&live(vec![remove.clone(), wrong]), &actor, &joined)
            .is_err()
    );
    assert_eq!(reopened.notification_projection().len(), 1);
    reopened
        .apply_notification_frame(&live(vec![remove]), &actor, &joined)
        .unwrap();
    assert!(reopened.notification_projection().is_empty());
    assert!(reopened.load().notification_client_state[id.as_str()].read);
}

#[test]
fn unrecognized_saved_filter_is_replaced_at_the_existing_cursor() {
    for saved_filter in [
        json!({"realm_ids": [REALM], "window_limit": 20}),
        json!({"unknown_filter_option": {"selection": ["example"]}}),
    ] {
        let mut original = store();
        let mut saved = serde_json::to_value(ClientLocalState::default()).unwrap();
        saved["demand_sync"]["filter"] = saved_filter.clone();
        saved["sync_cursor"] = json!("ak:cursor:YQ");
        saved["plain_local_data"] = json!({"keep": "account value"});
        assert!(serde_json::from_value::<AccountFilter>(saved_filter).is_err());
        original.save(serde_json::from_value(saved).unwrap());

        let mut reopened = LocalStateStore::with_path(&original.path);
        reopened.ensure_cached_loaded();
        let requested = AccountFilter {
            max_window_event_count: Some(20),
            ..Default::default()
        };
        assert_eq!(reopened.sync_cursor().as_deref(), Some("ak:cursor:YQ"));
        assert!(reopened.realm_detail_invalidated(REALM));
        assert!(reopened.should_replace_sync_demand_filter(&requested));
        reopened
            .save_sync_demand_filter(Some(requested.clone()))
            .unwrap();

        let mut next = LocalStateStore::with_path(&original.path);
        next.ensure_cached_loaded();
        assert_eq!(next.sync_cursor().as_deref(), Some("ak:cursor:YQ"));
        assert_eq!(next.cached.plain_local_data["keep"], "account value");
        assert!(!next.should_replace_sync_demand_filter(&requested));
        assert_eq!(
            serde_json::to_value(&next.cached.demand_sync).unwrap()["filter"],
            json!({"max_window_event_count": 20})
        );
    }
}

fn inbox_fixture() -> (arkret_sdk::AccountId, String, String) {
    use base64::Engine as _;
    let authority = crate::test_support::authority(&format!(
        "ak:did_core:web:inbox-{}.example",
        crate::operation::uuid_v7()
    ));
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([39; 32]);
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    crate::mls::runtime::store_account_mls_secret(secure.as_ref(), &authority, &secret).unwrap();
    let id = arkret_sdk::derive_notification_projection_id(
        &authority,
        &arkret_sdk::ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        &EVENT.parse().unwrap(),
        arkret_sdk::OrdinaryNotificationKind::Message,
    )
    .unwrap()
    .to_string();
    let key = crate::account_data::notification_inbox_account_data_key(&id).unwrap();
    (authority, id, key)
}
fn inbox_event(
    authority: &arkret_sdk::AccountId,
    key: &str,
    revision: u64,
    deleted: bool,
) -> Event {
    let mut payload = json!({"key":key,"expected_server_revision":(revision-1).to_string()});
    if deleted {
        payload["tombstone"] = json!(true);
    } else {
        let id = arkret_sdk::notification_inbox_account_data_key_notification_id(key).unwrap();
        let value = crate::account_data::notification_inbox_value(
            id.as_str(),
            arkret_sdk::NotificationInboxState::Archived,
            "01970e589d21-0001-a13f9c2e",
            "ak:device:01904100-0000-7000-8000-000000000001",
        )
        .unwrap();
        payload["encrypted_payload"] = crate::account_data::encrypt_account_data_value(
            authority,
            key,
            &serde_json::to_value(value).unwrap(),
        )
        .unwrap();
    }
    arkret_wire::test_support::raw_event_for_actor_at(
        "ak.account_data.set",
        arkret_wire::ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        arkret_sdk::ActorId::account(authority.clone()),
        payload,
        "2026-10-19T00:00:00.000Z".parse().unwrap(),
    )
    .unwrap()
}
fn apply_inbox_frame(
    store: &mut LocalStateStore,
    authority: &arkret_sdk::AccountId,
    input: Value,
) -> anyhow::Result<AccountSubscribeFrame> {
    let incoming = frame(input);
    let accepted = store.prepare_account_demand_frame(&incoming)?;
    if let Some(data) = &accepted.account_data {
        crate::sync_engine::apply_account_data_entries(store, &data.events, authority)?;
    }
    store.finish_account_demand_frame(&accepted)?;
    store.flush()?;
    Ok(accepted)
}
#[inline(never)]
fn inbox_store() -> Box<LocalStateStore> {
    Box::new(store())
}
#[inline(never)]
fn inbox_flags(device: &LocalStateStore, id: &str) -> (bool, bool) {
    let state = device.load();
    let disposition = &state.notification_client_state[id];
    (disposition.read, disposition.archived)
}
fn inbox_baseline(complete: bool) -> Value {
    json!({"kind":"delta","cursor":"ak:cursor:YQ","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["account_data_events"],"completed_channels":if complete {json!(["account_data_events"])} else {json!([])}},"account_data":{"events":[]}})
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn notification_inbox_delete_recovers_two_devices_and_cold_restart_without_changing_read() {
    let (authority, id, key) = inbox_fixture();
    let archive = inbox_event(&authority, &key, 1, false);
    let deletion = inbox_event(&authority, &key, 2, true);
    let mut first = inbox_store();
    let mut second = inbox_store();
    let second_path = second.path.clone();
    for device in [&mut first, &mut second] {
        device.set_notification_read(id.clone(), true);
        apply_inbox_frame(
            device,
            &authority,
            json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[archive]}}),
        )
        .unwrap();
        assert!(inbox_flags(device, &id).1);
    }
    assert!(
        first
            .apply_confirmed_notification_inbox_delete(&authority, &deletion)
            .unwrap()
    );
    apply_inbox_frame(
        &mut second,
        &authority,
        json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[deletion]}}),
    )
    .unwrap();
    drop(second);
    let second = Box::new(LocalStateStore::with_path(second_path));
    for device in [&first, &second] {
        let state = device.load();
        assert!(!state.notification_client_state[&id].archived);
        assert!(state.notification_client_state[&id].read);
        assert!(
            state.notification_projection.is_empty(),
            "an inbox deletion cannot recreate content"
        );
        assert_eq!(
            device.current_account_data_events()[0].event_id,
            deletion.event_id
        );
    }
}
#[test]
fn notification_inbox_old_archive_cannot_replace_delete_but_new_archive_can() {
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
    );
    let (authority, id, key) = inbox_fixture();
    let mut device = inbox_store();
    let deletion = inbox_event(&authority, &key, 2, true);
    device
        .apply_confirmed_notification_inbox_delete(&authority, &deletion)
        .unwrap();
    let old = inbox_event(&authority, &key, 1, false);
    let accepted = apply_inbox_frame(
        &mut device,
        &authority,
        json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[old]}}),
    )
    .unwrap();
    assert!(accepted.account_data.unwrap().events.is_empty());
    assert!(!inbox_flags(&device, &id).1);
    let new = inbox_event(&authority, &key, 3, false);
    apply_inbox_frame(
        &mut device,
        &authority,
        json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[new]}}),
    )
    .unwrap();
    assert!(inbox_flags(&device, &id).1);
    assert!(
        !device
            .apply_confirmed_notification_inbox_delete(&authority, &deletion)
            .unwrap()
    );
    assert!(inbox_flags(&device, &id).1);
}
#[test]
fn notification_inbox_baseline_absence_only_clears_on_completion() {
    let (authority, id, key) = inbox_fixture();
    let mut device = inbox_store();
    device.set_notification_read(id.clone(), true);
    device
        .apply_notification_inbox_event(&authority, &inbox_event(&authority, &key, 1, false))
        .unwrap();
    let approval = "ak:notification:01904100-0000-7000-8000-848727f328fe";
    device.set_notification_archived(approval, true);
    apply_inbox_frame(&mut device, &authority, inbox_baseline(false)).unwrap();
    assert!(inbox_flags(&device, &id).1);
    apply_inbox_frame(&mut device, &authority, inbox_baseline(true)).unwrap();
    assert_eq!(inbox_flags(&device, &id), (true, false));
    assert!(inbox_flags(&device, approval).1);
}
#[test]
fn notification_inbox_live_delete_survives_inflight_baseline() {
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
    );
    let (authority, _, key) = inbox_fixture();
    let mut another = inbox_store();
    apply_inbox_frame(&mut another, &authority, inbox_baseline(false)).unwrap();
    let deletion = inbox_event(&authority, &key, 2, true);
    another
        .apply_confirmed_notification_inbox_delete(&authority, &deletion)
        .unwrap();
    apply_inbox_frame(&mut another, &authority, inbox_baseline(true)).unwrap();
    assert_eq!(
        another.current_account_data_events()[0].event_id,
        deletion.event_id
    );
}
#[test]
fn notification_inbox_foreign_corrupt_and_same_revision_updates_do_not_unhide() {
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
    );
    let (authority, id, key) = inbox_fixture();
    let mut device = inbox_store();
    let archive = inbox_event(&authority, &key, 1, false);
    device
        .apply_notification_inbox_event(&authority, &archive)
        .unwrap();
    let other = crate::test_support::authority("ak:did_core:web:other-inbox.example");
    assert!(
        device
            .apply_confirmed_notification_inbox_delete(
                &other,
                &inbox_event(&authority, &key, 2, true)
            )
            .is_err()
    );
    let mut corrupt = inbox_event(&authority, &key, 2, false);
    corrupt
        .payload
        .insert("encrypted_payload".into(), json!({"ciphertext":"invalid"}));
    assert!(
        device
            .apply_notification_inbox_event(&authority, &corrupt)
            .is_err()
    );
    let conflict = inbox_event(&authority, &key, 1, true);
    let before = device.current_account_data_events();
    assert!(
        apply_inbox_frame(
            &mut device,
            &authority,
            json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[conflict]}})
        )
        .is_err()
    );
    assert_eq!(
        device.current_account_data_events()[0].event_id,
        before[0].event_id
    );
    assert!(inbox_flags(&device, &id).1);
}
fn apply(store: &mut LocalStateStore, frame: &AccountSubscribeFrame) -> AccountSubscribeFrame {
    let accepted = store.prepare_account_demand_frame(frame).unwrap();
    if let Some(cas) = accepted
        .account_data
        .as_ref()
        .and_then(|data| data.station_cas.as_ref())
    {
        store.apply_station_cas_account_data(std::slice::from_ref(cas));
    }
    store.finish_account_demand_frame(&accepted).unwrap();
    accepted
}

#[test]
fn older_list_page_cannot_resurrect_live_removal() {
    let mut store = store();
    let first = frame(
        json!({"kind":"delta","cursor":"ak:cursor:YQ","realm_list":{"snapshot_cursor":"ak:cursor:cw","snapshot_revision":10,"has_more": true, "realms":[{"realm_id":REALM,"revision":9,"activity_position":1,"membership":"join"}],"next_cursor":"ak:cursor:cA"}}),
    );
    apply(&mut store, &first);
    assert_eq!(
        store.sync_realm_list_after(),
        Some(Cursor::new("ak:cursor:cA").unwrap())
    );
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yg","realm_list_changes":{"upserts":[],"removals":[{"realm_id":REALM,"revision":11}]}}),
        ),
    );
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yw","realm_list":{"snapshot_cursor":"ak:cursor:cw","snapshot_revision":10,"has_more": false, "realms":[{"realm_id":REALM,"revision":10,"activity_position":1,"membership":"join","title":"old"}]}}),
        ),
    );
    assert!(!store.cached.realm_tree_projections.contains_key(REALM));
    assert_eq!(
        store.cached.demand_sync.summary_removals.get(REALM),
        Some(&11)
    );
    assert!(store.sync_realm_list_after().is_none());
}
#[test]
fn baseline_station_cas_preserves_interleaved_newer_row_and_prunes_only_at_completion() {
    let mut store = store();
    let row = |revision: u64, content| {
        json!({
            "account_data_key": "test.key",
            "revision": revision.to_string(),
            "content": {"value": content},
            "updated_at": "2026-09-10T00:00:00.000Z"
        })
    };
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:YQ","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["station_cas"],"completed_channels":[]},"account_data":{"events":[],"station_cas":{"upserts":[],"removals":[]}}}),
        ),
    );
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[],"station_cas":{"upserts":[row(8,"new")],"removals":[]}}}),
        ),
    );
    let accepted = apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yw","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["station_cas"],"completed_channels":["station_cas"]},"account_data":{"events":[],"station_cas":{"upserts":[row(7,"old")],"removals":[]}}}),
        ),
    );
    assert!(
        accepted
            .account_data
            .unwrap()
            .station_cas
            .unwrap()
            .upserts
            .is_empty()
    );
    assert_eq!(
        store.cached.station_cas_account_data["test.key"].revision,
        8
    );
}
/// Install a product view carrying the Realm's required current values.
fn install_ready_view(store: &mut LocalStateStore) {
    let row = |selector: arkret_wire::CurrentSelector, value: Value| {
        serde_json::from_value::<arkret_wire::CurrentState>(json!({
            "selector": selector,
            "revision": {
                "commit_id": arkret_wire::StreamCommitId::from_digest([0x21; 32]),
                "stream_position": 1
            },
            "value": value
        }))
        .unwrap()
    };
    crate::test_support::install_current_entries(
        store,
        REALM,
        vec![
            row(
                arkret_wire::CurrentSelector::RealmProfile,
                json!({"schema":"ak.schema.realm_profile.v1","title":"r"}),
            ),
            row(
                arkret_wire::CurrentSelector::RealmSettings,
                crate::test_support::realm_settings(),
            ),
        ],
    );
    assert!(store.current_product_view_ready(REALM));
}
#[test]
fn invalidation_rejects_old_detail_completion() {
    let mut store = store();
    install_ready_view(&mut store);
    assert!(!store.realm_detail_invalidated(REALM));
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:YQ","realms_page":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, false)}}}),
        ),
    );
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yg","realm_invalidations":[{"realm_id":REALM,"revision":3}]}),
        ),
    );
    let accepted = apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:Yw","realms_page":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, true)}}}),
        ),
    );
    assert!(accepted.realms_page.unwrap().entries.is_empty());
    assert!(store.realm_detail_invalidated(REALM));
    assert!(!store.current_product_view_ready(REALM));
}

#[test]
fn completed_detail_is_current_before_optional_product_cells_exist() {
    let mut store = store();
    let unrelated_realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [0x31; 32],
    ));
    assert!(!store.realm_detail_invalidated(REALM));
    assert!(!store.realm_detail_invalidated(unrelated_realm.as_str()));
    store
        .save_sync_demand_filter(Some(AccountFilter {
            realm_ids: Some(vec![arkret_sdk::RealmId::new(REALM).unwrap()]),
            ..Default::default()
        }))
        .unwrap();
    assert!(store.realm_detail_invalidated(REALM));
    assert!(!store.realm_detail_invalidated(unrelated_realm.as_str()));
    assert!(store.realm_detail_requires_replacement(REALM));
    apply(
        &mut store,
        &frame(
            json!({"kind":"delta","cursor":"ak:cursor:YQ","realms_page":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, true)}}}),
        ),
    );

    assert!(!store.realm_detail_invalidated(REALM));
    assert!(!store.realm_detail_requires_replacement(REALM));
    // Baseline completion is delivery progress, not a verified current
    // value or an authoring decision by the governing Station.
    assert!(store.realm_current_state_entries(REALM).is_empty());
    assert!(!store.current_product_view_ready(REALM));
}

#[test]
fn failed_frame_invalidates_partial_progress_before_batch_flush() {
    let mut store = store();
    store.ensure_cached_loaded();
    store.cached.current_generation = 4;
    store.cached.demand_sync.details.insert(
        REALM.into(),
        DetailState {
            complete: true,
            ..Default::default()
        },
    );
    store
        .cached
        .realm_tree_projections
        .insert(REALM.into(), json!({"title":"cached"}));
    install_ready_view(&mut store);
    let result = store.batch(|store| -> anyhow::Result<()> {
        store.set_current_generation(5);
        store.save_sync_cursor("ak:cursor:YQ");
        let result = Err(anyhow::anyhow!("frame reduction failed"));
        store.abort_account_demand_frame(4);
        result
    });
    assert!(result.is_err());
    assert_eq!(store.current_generation(), 4);
    assert!(store.sync_cursor().is_none());
    assert!(store.cached.demand_sync.filter.is_none());
    assert!(store.realm_detail_invalidated(REALM));
    assert!(store.current_product_view().is_none());
    assert!(!store.cached.demand_sync.details[REALM].complete);
}

#[test]
fn isolated_target_survives_cursor_advance_and_restart_until_exact_replay() {
    let mut original = store();
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: REALM.parse().unwrap(),
    };
    let head = |position, byte| arkret_sdk::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: position,
        commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
    };
    let trusted = head(3, 3);
    let pending = head(6, 6);
    original
        .save_verified_commit_stream_cursor(&stream, trusted.clone())
        .unwrap();
    original
        .stage_stream_isolation(&[(stream.clone(), pending.clone())].into())
        .unwrap();
    original.save_sync_cursor("ak:cursor:YQ");
    original.flush().unwrap();
    let mut reopened = LocalStateStore::with_path(&original.path);
    reopened.ensure_cached_loaded();
    assert_eq!(reopened.sync_cursor().as_deref(), Some("ak:cursor:YQ"));
    assert_eq!(
        reopened.verified_commit_stream_cursor(&stream).unwrap(),
        Some(trusted)
    );
    reopened.resolve_stream_isolation(&head(6, 99)).unwrap();
    reopened.resolve_stream_isolation(&head(5, 5)).unwrap();
    assert_eq!(reopened.isolated_heads(), vec![pending.clone()]);
    reopened.resolve_stream_isolation(&pending).unwrap();
    reopened.flush().unwrap();
    let mut next = LocalStateStore::with_path(&original.path);
    next.ensure_cached_loaded();
    assert!(next.isolated_heads().is_empty());
}

#[test]
fn verified_fork_survives_replay_and_restart() {
    let mut original = store();
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: REALM.parse().unwrap(),
    };
    let mut fork = arkret_sdk::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: 3,
        commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
    };
    original
        .save_verified_commit_stream_cursor(&stream, fork.clone())
        .unwrap();
    assert!(original.freeze_verified_fork(&fork).is_err());
    fork.commit_id = arkret_wire::StreamCommitId::from_digest([4; 32]);
    original.freeze_verified_fork(&fork).unwrap();
    original.resolve_stream_isolation(&fork).unwrap();
    original.flush().unwrap();
    let mut reopened = LocalStateStore::with_path(&original.path);
    reopened.ensure_cached_loaded();
    assert!(reopened.stream_frozen(&stream));
}
