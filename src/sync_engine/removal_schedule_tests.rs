use super::*;

const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

fn pending_schedule(realm: &arkret_sdk::RealmId) -> RemovalSchedule {
    let mut schedule = RemovalSchedule::default();
    schedule.pending.insert(realm.clone());
    schedule
}

#[test]
fn incomplete_scope_inventory_does_not_create_removal_gate() {
    let realm = arkret_sdk::RealmId::new(REALM).unwrap();
    let mut store = crate::state::isolated_store_for_tests("incomplete-removal-inventory");
    let mut schedule = pending_schedule(&realm);
    finish_removal_scope_round(&mut store, &realm, &[], &mut schedule, false);
    assert!(
        schedule.has_pending(),
        "incomplete discovery still needs a retry"
    );
    assert!(
        !store.realm_has_pending_mls_binding(REALM),
        "incomplete inventory is not evidence of a member-removal obligation"
    );
    assert!(store.all_move_submissions().is_empty());
}

#[test]
fn incomplete_scope_inventory_preserves_existing_member_removal_gate() {
    let realm = arkret_sdk::RealmId::new(REALM).unwrap();
    let mut store = crate::state::isolated_store_for_tests("existing-removal-inventory");
    let original = store.record_move_submission(
        "actual-remove",
        REALM,
        "mls_member_remove",
        crate::state::MoveSubmissionState::PendingMlsBinding,
        Some("accepted membership removal still needs its MLS transition".into()),
        None,
    );
    let mut schedule = pending_schedule(&realm);
    finish_removal_scope_round(&mut store, &realm, &[], &mut schedule, false);
    assert!(schedule.has_pending());
    assert!(store.realm_has_pending_mls_binding(REALM));
    assert_eq!(
        store.all_move_submissions(),
        vec![original],
        "discovery neither clears the real gate nor manufactures another removal"
    );
}

#[test]
fn removal_round_requires_every_exact_covered_stamp_before_clearing_real_gate() {
    let realm = arkret_sdk::RealmId::new(REALM).unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let group = scope.canonical_mls_group_id().unwrap();
    let base =
        arkret_sdk::EventId::new("ak:event:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml").unwrap();
    let mut store = crate::state::isolated_store_for_tests("covered-removal-inventory");
    // Local bookkeeping fixture, not a claim of cryptographic admission.
    store
        .save_mls_checkpoint_for_scope(
            &scope,
            garth::mls::checkpoint::encrypt_state(
                REALM,
                &group,
                1,
                b"snapshot-bytes",
                "secret",
                &[1; 16],
            )
            .unwrap(),
        )
        .unwrap();
    store.test_checkpoint_secret = "secret".into();
    store
        .record_mls_group_state_ref_for_scope(&scope, &group, 1, base)
        .unwrap();
    crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
    let desired = BTreeSet::new();
    let stamp = removal_scope_stamp(&store, &scope, &desired).unwrap();
    let mut schedule = pending_schedule(&realm);
    schedule
        .scopes
        .entry(realm.clone())
        .or_default()
        .empty
        .insert(group.to_string(), stamp);
    store.record_move_submission(
        "actual-remove",
        REALM,
        "mls_member_remove",
        crate::state::MoveSubmissionState::PendingMlsBinding,
        None,
        None,
    );
    let scopes = vec![(scope.clone(), desired)];
    let mut entries = store.realm_current_state_entries(REALM);
    let arkret_wire::CurrentState::Value { value, .. } = &mut entries[0];
    value["covered_key_access_revision"] = serde_json::json!("6");
    crate::test_support::install_current_entries(&mut store, REALM, entries);
    finish_removal_scope_round(&mut store, &realm, &scopes, &mut schedule, true);
    assert!(
        store.realm_has_pending_mls_binding(REALM),
        "a stale empty stamp cannot clear the gate"
    );
    assert!(schedule.has_pending());
    crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
    finish_removal_scope_round(&mut store, &realm, &scopes, &mut schedule, true);
    assert!(!store.realm_has_pending_mls_binding(REALM));
    assert!(!schedule.has_pending());
}

#[test]
fn pending_realm_round_robin_does_not_starve_later_realms() {
    let first = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned();
    let second = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1".to_owned();
    let mut schedule = RemovalSchedule::default();
    let a = schedule.next_realm(&[first, second]).unwrap();
    let b = schedule.next_realm(&[]).unwrap();
    assert_ne!(a, b);
    assert_eq!(schedule.next_realm(&[]), Some(a.clone()));
    schedule.pending.remove(&a);
    assert_eq!(schedule.next_realm(&[]), Some(b));
}

#[test]
fn removal_targets_keep_complete_actor_ids_and_remove_only_extras() {
    let station = arkret_sdk::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();
    let kept = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:kept.example".to_owned()).unwrap(),
        station.clone(),
    ));
    let removed = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:removed.example".to_owned()).unwrap(),
        station,
    ));
    let desired = BTreeSet::from([kept.clone()]);

    assert_eq!(
        removal_targets([removed.clone(), kept, removed.clone()], &desired,),
        vec![removed]
    );
}

#[test]
fn empty_removal_stamp_requires_exact_covered_station_current() {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let group_id = scope.canonical_mls_group_id().unwrap();
    let base =
        arkret_sdk::EventId::new("ak:event:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml").unwrap();
    let mut store = crate::state::isolated_store_for_tests("removal-empty-stamp");
    let checkpoint = garth::mls::checkpoint::encrypt_state(
        REALM,
        &group_id,
        1,
        b"snapshot-bytes",
        "secret",
        &[1; 16],
    )
    .unwrap();
    store
        .save_mls_checkpoint_for_scope(&scope, checkpoint)
        .unwrap();
    store.test_checkpoint_secret = "secret".into();
    store
        .record_mls_group_state_ref_for_scope(&scope, &group_id, 1, base)
        .unwrap();
    let desired = BTreeSet::new();

    assert!(removal_scope_stamp(&store, &scope, &desired).is_none());
    crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
    assert!(removal_scope_stamp(&store, &scope, &desired).is_some());

    let mut entries = store.realm_current_state_entries(REALM);
    let arkret_wire::CurrentState::Value { value, .. } = &mut entries[0];
    value["covered_key_access_revision"] = serde_json::json!(6);
    crate::test_support::install_current_entries(&mut store, REALM, entries);
    assert!(removal_scope_stamp(&store, &scope, &desired).is_none());
}
