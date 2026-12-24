use super::*;

fn account(
    profile: &str,
    principal: &str,
    service: &str,
    did: &str,
    device: &str,
    route: &str,
) -> ActiveAccountContext {
    ActiveAccountContext::new(
        profile.to_owned(),
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(principal.to_owned()).unwrap(),
            arkret_sdk::DidCoreId::new(service.to_owned()).unwrap(),
        ),
        arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
        arkret_sdk::PrincipalResolutionProjection {
            did: arkret_sdk::Did::new(did.to_owned()).unwrap(),
            method_history_head: "head-1".to_owned(),
            version_id: "1".to_owned(),
            resolution_event_ref: format!("ak:event:{}", "A".repeat(44)),
            updated_at: arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 22, 12, 0, 0)
                .unwrap(),
        },
        arkret_sdk::DeviceId::new(device.to_owned()).unwrap(),
        Url::parse(route).unwrap(),
    )
    .unwrap()
}

fn alice(service: &str, route: &str) -> ActiveAccountContext {
    account(
        "ak:profile:019b0000-0000-7000-8000-000000000001",
        "ak:did_core:webvh:zAlice",
        service,
        "did:webvh:zAlice:users.example:alice",
        "ak:device:019b0000-0000-7000-8000-000000000001",
        route,
    )
}

#[test]
fn default_config_is_signed_out_without_placeholder_identity() {
    let config = ClientConfig::default();
    assert!(config.active_account.is_none());
    assert!(config.session_credential.is_empty());
    assert_eq!(
        config.stations,
        vec![Url::parse("https://local.host").unwrap()]
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn active_profile_label_repair_preserves_credentials_selection_and_custom_labels() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let first = crate::test_support::AccountFixture::new("ak:did_core:web:label.example")
        .profile_id(format!("profile-{}", uuid_v7()))
        .device(&format!("ak:device:{}", uuid_v7()))
        .build();
    let mut second = crate::test_support::AccountFixture::new("ak:did_core:web:label.example")
        .station("ak:did_core:web:other-station.example")
        .profile_id(format!("profile-{}", uuid_v7()))
        .device(&format!("ak:device:{}", uuid_v7()))
        .build();
    // Separate Accounts retain separate PCRs even with the same principal.
    second.principal_control_realm_id =
        crate::test_support::realm_id("ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1");
    let mut profiles = MultiProfileConfig::default();
    profiles
        .upsert_and_activate(AccountProfile::new(first.clone(), "first-secret".into()))
        .unwrap();
    profiles
        .upsert_and_activate(AccountProfile::new(second.clone(), "second-secret".into()))
        .unwrap();
    let mut store = LocalConfigStore::with_path(&path);
    persist_session_credential_secret(&first, "first-secret").unwrap();
    persist_session_credential_secret(&second, "second-secret").unwrap();
    store
        .save_account_selection(Some(second.clone()), &profiles)
        .unwrap();
    let config_before = fs::read(&path).unwrap();
    assert!(
        !store
            .repair_active_profile_label(&first, "wrong-station")
            .unwrap()
    );
    let mut replaced_pcr = second.clone();
    replaced_pcr.principal_control_realm_id = first.principal_control_realm_id.clone();
    assert!(
        !store
            .repair_active_profile_label(&replaced_pcr, "stale-pcr")
            .unwrap()
    );
    let mut replaced_device = second.clone();
    replaced_device.device_id = first.device_id.clone();
    assert!(
        !store
            .repair_active_profile_label(&replaced_device, "stale-device")
            .unwrap()
    );
    assert!(
        store
            .repair_active_profile_label(&second, " verified-handle ")
            .unwrap()
    );
    assert!(
        !store
            .repair_active_profile_label(&second, "replacement")
            .unwrap()
    );
    let restored = LocalConfigStore::with_path(&path).load_profiles();
    assert_eq!(restored.active_profile_id, Some(second.profile_id.clone()));
    assert_eq!(restored.profiles[0].label, "");
    assert_eq!(restored.profiles[0].session_credential, "first-secret");
    assert_eq!(restored.profiles[1].label, "verified-handle");
    assert_eq!(restored.profiles[1].session_credential, "second-secret");
    assert_eq!(fs::read(&path).unwrap(), config_before);
    let raw = fs::read_to_string(store.profiles_path()).unwrap();
    assert!(!raw.contains("first-secret"));
    assert!(!raw.contains("second-secret"));
    clear_session_credential_secret(&first);
    clear_session_credential_secret(&second);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn neutral_station_choice_survives_cold_load_without_an_account() {
    let root = std::env::temp_dir().join(format!("inkson-neutral-station-{}", uuid_v7()));
    let path = root.join("config.json");
    let mut store = LocalConfigStore::with_path(&path);
    let selected = store
        .save_neutral_station_choice("  http://127.0.0.1:18932  ")
        .unwrap();
    assert_eq!(selected, "http://127.0.0.1:18932/");
    let cold = LocalConfigStore::with_path(&path).load();
    assert_eq!(cold.stations[0].as_str(), "http://127.0.0.1:18932/");
    assert!(
        cold.stations
            .iter()
            .any(|station| station.as_str() == "https://local.host/")
    );
    assert!(cold.active_account.is_none());
    assert!(cold.session_credential.is_empty());
    store
        .save_neutral_station_choice("http://127.0.0.1:18932/")
        .unwrap();
    assert_eq!(store.load().stations.len(), cold.stations.len());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn neutral_station_choice_cold_hydration_never_opens_an_account_backend() {
    let root = std::env::temp_dir().join(format!("inkson-neutral-backend-{}", uuid_v7()));
    let path = root.join("config.json");
    let mut store = LocalConfigStore::with_path(&path);
    store
        .save_neutral_station_choice("http://127.0.0.1:18932/")
        .unwrap();
    let cold = LocalConfigStore::with_path(&path);
    let mut persisted = cold.read_persisted_config().unwrap();
    persisted.session_credential = "untrusted-plaintext".to_owned();
    let restored = cold.rehydrate_config_using(persisted, || {
        panic!("neutral hydration must not probe a credential backend")
    });
    assert!(restored.active_account.is_none());
    assert!(restored.session_credential.is_empty());
    assert_eq!(restored.stations[0].as_str(), "http://127.0.0.1:18932/");
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn neutral_station_choice_does_not_rebind_an_accepted_account() {
    let root = std::env::temp_dir().join(format!("inkson-neutral-identity-{}", uuid_v7()));
    let path = root.join("config.json");
    let accepted = alice("ak:did_core:webvh:zServerA", "https://principal-a.example/");
    let mut store = LocalConfigStore::with_path(&path);
    store.save(ClientConfig::authenticated(accepted.clone(), String::new()));
    store
        .save_neutral_station_choice("https://principal-b.example/")
        .unwrap();
    let cold = LocalConfigStore::with_path(&path).load();
    let retained = cold.active_account.unwrap();
    assert_eq!(retained.authority, accepted.authority);
    assert_eq!(retained.device_id, accepted.device_id);
    assert_eq!(retained.server_url, accepted.server_url);
    assert_eq!(cold.stations[0].as_str(), "https://principal-b.example/");
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn invalid_neutral_station_choice_leaves_durable_selection_unchanged() {
    let root = std::env::temp_dir().join(format!("inkson-neutral-invalid-{}", uuid_v7()));
    let path = root.join("config.json");
    let mut store = LocalConfigStore::with_path(&path);
    store
        .save_neutral_station_choice("https://principal.example/")
        .unwrap();
    let before = fs::read(&path).unwrap();
    for invalid in [
        "h",
        "http://remote.example",
        "https://user:secret@remote.example",
    ] {
        assert!(store.save_neutral_station_choice(invalid).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    assert_eq!(
        store.load().stations[0].as_str(),
        "https://principal.example/"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn neutral_station_choice_reports_actual_persist_failure() {
    let root = std::env::temp_dir().join(format!("inkson-neutral-failure-{}", uuid_v7()));
    fs::create_dir_all(&root).unwrap();
    let blocked = root.join("blocked-parent");
    fs::write(&blocked, b"not a directory").unwrap();
    let mut store = LocalConfigStore::with_path(blocked.join("config.json"));
    assert!(
        store
            .save_neutral_station_choice("https://principal.example/")
            .is_err()
    );
    assert!(store.persist_error().is_some());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn current_principal_cannot_rebind_a_persisted_account_pcr() {
    let mut profiles = MultiProfileConfig::default();
    let original = alice("ak:did_core:webvh:zServerA", "https://principal-a.example/");
    profiles
        .upsert_and_activate(AccountProfile::new(original.clone(), "old".to_owned()))
        .unwrap();
    let mut changed = original.clone();
    changed.principal_control_realm_id =
        arkret_sdk::RealmId::new("ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1").unwrap();
    assert!(
        profiles
            .upsert_and_activate(AccountProfile::new(changed, "new".to_owned()))
            .is_err()
    );
    assert_eq!(
        profiles
            .active()
            .unwrap()
            .account
            .principal_control_realm_id,
        original.principal_control_realm_id
    );
    assert_eq!(profiles.active().unwrap().session_credential, "old");
}

#[test]
fn profile_upsert_keys_only_by_authority_pair() {
    let mut profiles = MultiProfileConfig::default();
    let first = alice("ak:did_core:webvh:zServerA", "https://principal-a.example/");
    let stable_profile_id = profiles
        .upsert_and_activate(AccountProfile::new(first.clone(), "token-a".to_owned()))
        .unwrap();

    let mut relocated = first;
    relocated.resolution = arkret_sdk::PrincipalResolutionProjection {
        did: arkret_sdk::Did::new("did:webvh:zAlice:new.example:people:alice".to_owned()).unwrap(),
        method_history_head: "head-2".to_owned(),
        version_id: "2".to_owned(),
        resolution_event_ref: format!("ak:event:{}", "B".repeat(44)),
        updated_at: arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 22, 12, 1, 0).unwrap(),
    };
    relocated.server_url = Url::parse("https://principal-a-mirror.example/").unwrap();
    let updated_profile_id = profiles
        .upsert_and_activate(AccountProfile::new(relocated, "token-b".to_owned()))
        .unwrap();

    assert_eq!(profiles.profiles.len(), 1);
    assert_eq!(stable_profile_id, updated_profile_id);
    assert_eq!(
        profiles.active().unwrap().account.resolution.version_id,
        "2"
    );
    assert_eq!(
        profiles.active().unwrap().account.server_url.as_str(),
        "https://principal-a-mirror.example/"
    );
}

#[test]
fn same_principal_on_different_authority_is_a_distinct_profile_and_secret() {
    let first = alice("ak:did_core:webvh:zServerA", "https://principal-a.example/");
    let second = alice("ak:did_core:webvh:zServerB", "https://principal-b.example/");
    let mut profiles = MultiProfileConfig::default();
    profiles
        .upsert_and_activate(AccountProfile::new(first.clone(), "token-a".to_owned()))
        .unwrap();
    profiles
        .upsert_and_activate(AccountProfile::new(second.clone(), "token-b".to_owned()))
        .unwrap();

    assert_eq!(profiles.profiles.len(), 2);
    assert_ne!(
        session_credential_secret_key(&first).unwrap(),
        session_credential_secret_key(&second).unwrap()
    );
}

#[test]
fn incompatible_profile_rows_leave_other_accounts_selectable() {
    let account = alice("ak:did_core:webvh:zServerA", "https://principal-a.example/");
    let id = &account.profile_id;
    let row = AccountProfile::new(account.clone(), String::new());
    let config: MultiProfileConfig = serde_json::from_value(serde_json::json!({
        "active_profile_id": id, "profiles": [{"legacy":true}, row]
    }))
    .unwrap();
    assert_eq!(
        config.active().unwrap().account.authority,
        account.authority
    );

    let mut root: crate::state::RootIndex = serde_json::from_value(serde_json::json!({
        "active_profile_id": "retired",
        "device_prefs": {"values":{"theme":"dark","old_format":{"locale":"en"}}},
        "known_profiles": [{"profile_id":"retired"}, {"profile_id":id,"authority":account.authority}]
    })).unwrap();
    assert!(root.active_entry().is_none());
    assert_eq!(root.device_prefs.values.len(), 1);
    assert_eq!(root.device_prefs.values["theme"], "dark");
    root.active_profile_id = Some(id.clone());
    assert_eq!(root.active_entry().unwrap().authority, account.authority);
}

#[test]
fn persisted_config_and_profile_reject_unknown_or_old_identity_shapes() {
    assert!(
        serde_json::from_value::<ClientConfig>(serde_json::json!({
            "server_url": "https://principal.example",
            "stations": ["https://principal.example"],
            "principal_id": "ak:did_core:web:alice.example",
            "device_id": "ak:device:019b0000-0000-7000-8000-000000000001",
            "session_credential": ""
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<MultiProfileConfig>(serde_json::json!({
            "active_profile_id": null,
            "profiles": [],
            "active_principal": "ak:did_core:web:shadow.example"
        }))
        .is_err()
    );
}

#[test]
fn validate_server_url_allows_https_and_loopback_http() {
    assert!(validate_server_url("https://arkret.example").is_ok());
    assert!(validate_server_url("http://127.0.0.1:8787").is_ok());
    assert!(validate_server_url("http://[::1]:8787").is_ok());
    assert!(validate_server_url("http://arkret.example").is_err());
    // A Station route is an origin: userinfo, query and fragment would
    // ride along into every endpoint joined onto it.
    assert!(validate_server_url("https://user:pass@arkret.example").is_err());
    assert!(validate_server_url("https://arkret.example/?next=x").is_err());
    assert!(validate_server_url("https://arkret.example/#frag").is_err());
    assert!(validate_server_url("ftp://localhost").is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn recovery_pcr_pin_requires_readable_unambiguous_metadata() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/tests/recovery");
    fs::create_dir_all(&root).unwrap();
    let directory = tempfile::tempdir_in(&root).unwrap();
    let store = LocalConfigStore::with_path(directory.path().join("config.json"));
    let account = crate::test_support::AccountFixture::new("ak:did_core:web:pin.example").build();
    let verify =
        || store.verify_recovery_pin(&account.authority, &account.principal_control_realm_id);
    verify().unwrap();
    let path = store.profiles_path();
    fs::create_dir(&path).unwrap();
    assert!(verify().is_err());
    fs::remove_dir(&path).unwrap();
    fs::write(&path, b"{").unwrap();
    assert!(verify().is_err());
    let row = serde_json::to_value(&account).unwrap();
    let install = |rows| {
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"profiles":rows})).unwrap(),
        )
        .unwrap()
    };
    install(vec![row.clone()]);
    verify().unwrap();
    let other =
        crate::test_support::realm_id("ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1");
    assert!(
        store
            .verify_recovery_pin(&account.authority, &other)
            .is_err()
    );
    install(vec![row.clone(), row.clone()]);
    assert!(verify().is_err());
    install(vec![serde_json::json!({"authority": account.authority})]);
    assert!(verify().is_err());
}
