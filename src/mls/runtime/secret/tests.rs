use arkret_sdk::{Did, DidCoreId, project_did_to_core_id};

use super::*;
use crate::secure_key_store::MemorySecureKeyStore;

fn authority(principal_did: &str, server_id: &str) -> AccountId {
    let did = Did::new(principal_did).unwrap();
    AccountId::new(
        project_did_to_core_id(&did).unwrap(),
        DidCoreId::new(server_id).unwrap(),
    )
}

fn device(number: u8) -> DeviceId {
    DeviceId::new(format!("ak:device:01904100-0000-7000-8000-{number:012}")).unwrap()
}

#[tokio::test]
async fn rotation_resume_preserves_newer_keys_and_never_rewrites_activated_checkpoints() {
    let store = MemorySecureKeyStore::new();
    let account = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    let state = crate::runtime::input::StateStoreHandle::new(
        |_| panic!("activation replay must not read mutable checkpoints"),
        |_| panic!("activation replay must not overwrite checkpoints"),
    );
    let rotation = AccountMlsSecretRotation {
        previous_version: 1,
        new_version: 2,
        new_secret: URL_SAFE_NO_PAD.encode([2; 32]),
        rewrapped_checkpoints: BTreeMap::new(),
        failed_realms: Vec::new(),
    };
    store_account_mls_secret_version(&store, &account, 1, &URL_SAFE_NO_PAD.encode([1; 32]))
        .unwrap();
    store_account_mls_secret_version(&store, &account, 2, &rotation.new_secret).unwrap();
    commit_account_mls_secret_rotation(&state, &store, &account, &rotation)
        .await
        .unwrap();
    assert!(
        store
            .get_secret(&account_mls_secret_key_for_version(&account, 1).unwrap())
            .unwrap()
            .is_some()
    );
    let mut conflicting = rotation.clone();
    conflicting.new_secret = "foreign".into();
    assert!(
        commit_account_mls_secret_rotation(&state, &store, &account, &conflicting)
            .await
            .is_err()
    );
    let newer = URL_SAFE_NO_PAD.encode([3; 32]);
    store_account_mls_secret_version(&store, &account, 3, &newer).unwrap();
    assert!(
        commit_account_mls_secret_rotation(&state, &store, &account, &rotation)
            .await
            .is_err()
    );
    assert_eq!(
        load_account_mls_secret(&store, &account)
            .unwrap()
            .unwrap()
            .secret,
        newer
    );
}

#[tokio::test]
async fn verified_account_keybag_selects_exact_generation_across_rotations() {
    let store = MemorySecureKeyStore::new();
    let account = authority("did:web:alice.example", "ak:did_core:web:station.example");
    let other = authority("did:web:alice.example", "ak:did_core:web:other.example");
    let older = StoredAccountMlsSecret {
        version: 31,
        secret: URL_SAFE_NO_PAD.encode([1; 32]),
    };
    let newer = StoredAccountMlsSecret {
        version: 42,
        secret: URL_SAFE_NO_PAD.encode([2; 32]),
    };
    let older_ref = account_secret_reference(&older.secret).unwrap();
    let newer_ref = account_secret_reference(&newer.secret).unwrap();
    replace_account_mls_secret_versions(&store, &account, &[older.clone(), newer.clone()])
        .await
        .unwrap();
    mark_account_mls_secret_verified(&store, &account)
        .await
        .unwrap();
    assert_eq!(
        load_account_mls_secret(&store, &account).unwrap(),
        Some(newer.clone())
    );
    assert_eq!(
        load_account_mls_secret_by_ref(&store, &account, &older_ref)
            .unwrap()
            .as_deref(),
        Some(&older.secret)
    );
    assert_eq!(
        load_account_mls_secret_by_ref(&store, &account, &newer_ref)
            .unwrap()
            .as_deref(),
        Some(&newer.secret)
    );
    assert!(
        load_account_mls_secret_by_ref(&store, &other, &older_ref)
            .unwrap()
            .is_none()
    );
    replace_account_mls_secret_versions(&store, &account, &[newer])
        .await
        .unwrap();
    mark_account_mls_secret_verified(&store, &account)
        .await
        .unwrap();
    assert!(
        load_account_mls_secret_by_ref(&store, &account, &older_ref)
            .unwrap()
            .is_none()
    );
}

#[test]
fn account_secret_priority_preserves_nonempty_utf8_and_missing_semantics() {
    let store = MemorySecureKeyStore::new();
    let authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    assert!(
        load_account_mls_secret(&store, &authority)
            .unwrap()
            .is_none()
    );
    store
        .store_secret(
            &account_mls_secret_catalog_key(&authority).unwrap(),
            "[1,7,64]",
        )
        .unwrap();
    let high = account_mls_secret_key_for_version(&authority, 64).unwrap();
    let middle = account_mls_secret_key_for_version(&authority, 7).unwrap();
    let low = account_mls_secret_key_for_version(&authority, 1).unwrap();
    store.store_secret(&high, " \t").unwrap();
    store.store_secret(&middle, "current").unwrap();
    store.store_secret_bytes(&low, &[0xff]).unwrap();
    assert_eq!(
        load_account_mls_secret(&store, &authority).unwrap(),
        Some(StoredAccountMlsSecret {
            version: 7,
            secret: "current".to_owned()
        })
    );
    store.delete_secret(&middle).unwrap();
    assert!(load_account_mls_secret(&store, &authority).is_err());
    store.delete_secret(&low).unwrap();
    assert!(
        load_account_mls_secret(&store, &authority)
            .unwrap()
            .is_none()
    );
    assert_eq!(store.get_secret(&high).unwrap().as_deref(), Some(" \t"));
}

#[test]
fn account_secret_is_reused_within_exact_authority() {
    let store = MemorySecureKeyStore::new();
    let authority = authority(
        "did:webvh:z6mkalice:old.example:alice",
        "ak:did_core:web:server.example",
    );
    let first = load_or_create_account_mls_secret(&store, &authority).unwrap();
    let second = load_or_create_account_mls_secret(&store, &authority).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.len(), 43);
}

#[test]
fn checkpoint_secret_load_does_not_create() {
    let store = MemorySecureKeyStore::new();
    let authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    let missing = load_device_checkpoint_secret(&store, &authority, &device(1)).unwrap_err();
    assert!(matches!(missing, SecureKeyStoreError::NotFound));
    assert!(store.list_secret_keys(None).unwrap().is_empty());
}

#[test]
fn same_core_relocation_keeps_the_account_secret_key() {
    let old_authority = authority(
        "did:webvh:z6mkalice:old.example:alice",
        "ak:did_core:web:server.example",
    );
    let relocated_authority = authority(
        "did:webvh:z6mkalice:new.example:users:alice",
        "ak:did_core:web:server.example",
    );
    assert_eq!(old_authority, relocated_authority);
    assert_eq!(
        account_mls_secret_key(&old_authority).unwrap(),
        account_mls_secret_key(&relocated_authority).unwrap()
    );
}

#[test]
fn same_principal_on_different_servers_has_distinct_secrets() {
    let store = MemorySecureKeyStore::new();
    let first = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-a.example",
    );
    let second = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-b.example",
    );
    store_account_mls_secret(&store, &first, "server-a-secret").unwrap();
    store_account_mls_secret(&store, &second, "server-b-secret").unwrap();

    assert_eq!(
        load_account_mls_secret(&store, &first)
            .unwrap()
            .unwrap()
            .secret,
        "server-a-secret"
    );
    assert_eq!(
        load_account_mls_secret(&store, &second)
            .unwrap()
            .unwrap()
            .secret,
        "server-b-secret"
    );
    assert_ne!(
        account_mls_secret_key(&first).unwrap(),
        account_mls_secret_key(&second).unwrap()
    );
}

#[test]
fn account_secret_is_shared_across_devices_but_keypackage_state_is_not() {
    let store = MemorySecureKeyStore::new();
    let authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    let first_device = device(1);
    let second_device = device(2);
    store_account_mls_secret(&store, &authority, "shared-secret").unwrap();
    assert_eq!(
        load_device_checkpoint_secret(&store, &authority, &first_device).unwrap(),
        load_device_checkpoint_secret(&store, &authority, &second_device).unwrap()
    );

    assert_ne!(
        mls_key_package_identity_state_key(&authority, &first_device, "ak:keypackage:one").unwrap(),
        mls_key_package_identity_state_key(&authority, &second_device, "ak:keypackage:one")
            .unwrap()
    );
}

#[test]
fn keypackage_inventory_is_v1_and_authority_device_scoped() {
    let first_authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-a.example",
    );
    let second_authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-b.example",
    );
    let first_device = device(1);
    let second_device = device(2);
    let key = mls_key_package_inventory_key(&first_authority, &first_device).unwrap();
    assert!(key.starts_with("inkson.mls_key_package.inventory.v1."));
    assert_ne!(
        key,
        mls_key_package_inventory_key(&second_authority, &first_device).unwrap()
    );
    assert_ne!(
        key,
        mls_key_package_inventory_key(&first_authority, &second_device).unwrap()
    );
}

#[tokio::test]
async fn recovered_version_replaces_stale_higher_versions_only_in_its_authority() {
    let store = MemorySecureKeyStore::new();
    let first = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-a.example",
    );
    let second = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server-b.example",
    );
    store_account_mls_secret_version(&store, &first, 3, &URL_SAFE_NO_PAD.encode([3; 32])).unwrap();
    let other = URL_SAFE_NO_PAD.encode([4; 32]);
    store_account_mls_secret_version(&store, &second, 3, &other).unwrap();
    let recovered = URL_SAFE_NO_PAD.encode([2; 32]);
    replace_account_mls_secret_versions(
        &store,
        &first,
        &[StoredAccountMlsSecret {
            version: 2,
            secret: recovered.clone(),
        }],
    )
    .await
    .unwrap();
    mark_account_mls_secret_verified(&store, &first)
        .await
        .unwrap();

    assert_eq!(
        load_account_mls_secret(&store, &first)
            .unwrap()
            .unwrap()
            .secret,
        recovered
    );
    assert_eq!(
        load_account_mls_secret(&store, &second)
            .unwrap()
            .unwrap()
            .secret,
        other
    );
}

#[test]
fn a_rotation_skips_an_undecryptable_realm_and_rewraps_the_rest() {
    let store = MemorySecureKeyStore::new();
    let authority = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    store_account_mls_secret(&store, &authority, "old-secret").unwrap();
    let mut good = persistence::encrypt_state(
        "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE",
        "group-a",
        4,
        b"state",
        "old-secret",
        b"salt",
    )
    .unwrap();
    good.rebind("old-secret", 2, None).unwrap();
    good.app_messages_observed = 3;
    let foreign = persistence::encrypt_state(
        "ak:realm:Afa-XWDzmMaAI5o0i4JEB845_F-vdio4zG-xF_FzJHK1",
        "group-b",
        2,
        b"state",
        "another-secret",
        b"salt",
    )
    .unwrap();
    let checkpoints = BTreeMap::from([
        ("realm-a".to_owned(), good.clone()),
        ("realm-b".to_owned(), foreign),
    ]);
    let rotation = prepare_account_mls_secret_rotation(&store, &authority, &checkpoints)
        .expect("rotation prepares");
    assert_eq!(rotation.previous_version, 1);
    assert_eq!(rotation.new_version, 2);
    assert_eq!(rotation.rewrapped_checkpoints.len(), 1);
    assert_eq!(
        rotation
            .failed_realms
            .iter()
            .map(|(realm, _)| realm.as_str())
            .collect::<Vec<_>>(),
        ["realm-b"]
    );
    let rotated = &rotation.rewrapped_checkpoints["realm-a"];
    assert_eq!(rotated.epoch, good.epoch);
    assert_eq!(rotated.admission_epoch, good.admission_epoch);
    assert_eq!(rotated.app_messages_observed, good.app_messages_observed);
    assert_eq!(rotated.epoch_started_at, good.epoch_started_at);
    assert_eq!(
        persistence::decrypt_envelope(rotated, &rotation.new_secret)
            .unwrap()
            .as_slice(),
        b"state".to_vec()
    );
}

#[tokio::test]
async fn installed_single_use_disposal_is_distinct_from_lost_material_before_consume() {
    let store = MemorySecureKeyStore::new();
    let account = authority(
        "did:webvh:z6mkalice:alice.example",
        "ak:did_core:web:server.example",
    );
    let local = device(1);
    let reference = "ak:keypackage:one";
    store_mls_key_package_identity_state_durable(&store, &account, &local, reference, &[1, 2])
        .await
        .unwrap();
    assert_eq!(
        key_package_material(&store, &account, &local, reference)
            .await
            .unwrap(),
        KeyPackageMaterial::Available
    );
    for _ in 0..2 {
        retire_installed_key_package(&store, &account, &local, reference)
            .await
            .unwrap();
        assert!(
            load_mls_key_package_identity_state(&store, &account, &local, reference)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            key_package_material(&store, &account, &local, reference)
                .await
                .unwrap(),
            KeyPackageMaterial::Retired
        );
    }
    for (endpoint, key) in [(device(2), reference), (local, "ak:keypackage:other")] {
        assert_eq!(
            key_package_material(&store, &account, &endpoint, key)
                .await
                .unwrap(),
            KeyPackageMaterial::Missing
        );
    }
}
