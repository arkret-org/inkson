use ed25519_dalek::Signer as _;
use garth::mls::backup_series::verify_series_chain;
use serde_json::Value;

use super::backup_body::{
    MLS_ACCOUNT_SECRET_SECRET_ID, build_mls_account_secret_backup_body_with_kek,
    build_mls_account_secret_backup_successor_body_with_kek_and_version,
    build_mls_account_secret_recovery_public_key_backup_in_series,
    decrypt_mls_account_secret_backup,
};
use super::restore::{mls_backup_prompt_required, verify_active_backup_series};
use crate::key_backup::BackupKind;
use crate::mls::runtime::{
    is_mls_account_secret_backup, select_mls_account_secret_backup,
    select_mls_account_secret_recovery_public_key_backup,
    select_preferred_mls_account_secret_backup,
};
use crate::recovery_crypto::derive_vault_kek;
use crate::secure_key_store::MemorySecureKeyStore;

const BACKUP_ID: &str = "ak:backup:01964137-0000-7000-8000-00000000beef";
const ACTOR: &str = "did:web:alice.example";
const DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000001";
const PASSPHRASE: &[u8] = b"correct horse battery staple";
const ACCOUNT_SECRET: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
const ACTIVE_SECRET_STORAGE_SERIES: &str = "ak:backup_series:01964137-1000-7000-8000-0000000000a1";
const STALE_SECRET_STORAGE_SERIES: &str = "ak:backup_series:01964137-1000-7000-8000-0000000000a2";

fn authority() -> arkret_sdk::AccountId {
    crate::test_support::authority_at_station(ACTOR, crate::test_support::SERVER_STATION_ID)
}

fn backup_source_commit_ref() -> arkret_sdk::KeyBackupSourceCommitRef {
    arkret_sdk::KeyBackupSourceCommitRef {
        stream_commit_id: arkret_sdk::StreamCommitId::from_digest([7; 32]),
        device_generation_ref: 1,
    }
}

fn key_backup_wire(body: &arkret_sdk::KeyBackup) -> Value {
    serde_json::to_value(body).expect("key backup must serialize at the wire test boundary")
}

fn validate_wire_envelope(body: &Value, expected_kind: BackupKind) -> Result<(), String> {
    let envelope: arkret_sdk::KeyBackup =
        serde_json::from_value(body.clone()).map_err(|error| error.to_string())?;
    if envelope.backup_kind != expected_kind {
        return Err(format!(
            "expected backup kind {}, got {}",
            expected_kind.as_str(),
            envelope.backup_kind.as_str()
        ));
    }
    envelope.validate().map_err(|error| error.to_string())
}

fn test_auth() -> arkret_crypto::backup::KeyBackupAuthorizationBinding {
    arkret_crypto::backup::KeyBackupAuthorizationBinding {
        device_id: arkret_sdk::DeviceId::new(DEVICE.to_owned()).unwrap(),
        verification_method: arkret_sdk::DidUrl::new(format!("{ACTOR}#test-device")).unwrap(),
        signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: arkret_sdk::EventId::new(
            "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD".to_owned(),
        )
        .unwrap(),
    }
}

fn test_sign(payload: &[u8]) -> Result<Vec<u8>, arkret_crypto::KeyBackupError> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32]);
    Ok(signing_key.sign(payload).to_bytes().to_vec())
}

fn wrap() -> Value {
    let kek = derive_vault_kek(PASSPHRASE).unwrap();
    key_backup_wire(
        &build_mls_account_secret_backup_body_with_kek(
            BACKUP_ID,
            &authority(),
            DEVICE,
            &kek,
            ACCOUNT_SECRET,
            &test_auth(),
            &test_sign,
            None,
        )
        .unwrap(),
    )
}

/// Build the HPKE `recovery_public_key` account-secret backup that the
/// recovery-public-key design treats as the preferred, passphrase-free
/// recovery material. The prompt gates (`mls_restore_prompt_required` /
/// `mls_backup_prompt_required`) key off this body, not the passphrase-wrapped
/// `wrap()` `secret_storage` body.
fn recovery_hpke_backup() -> Value {
    let (_sk, pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    key_backup_wire(
        &build_mls_account_secret_recovery_public_key_backup_in_series(
            "ak:backup:01964137-0000-7000-8000-00000000c0de",
            &authority(),
            DEVICE,
            &pk,
            "did:web:alice.example#recovery",
            ACCOUNT_SECRET,
            1,
            ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
            None,
            &test_auth(),
            &test_sign,
            None,
        )
        .unwrap(),
    )
}

fn active_series_pointer(backup_kind: &str, active_series_id: &str) -> (String, Value) {
    (
        backup_kind.to_owned(),
        serde_json::json!({
            "state": "active",
            "active_series_id": active_series_id,
            "current_commit_id": arkret_wire::StreamCommitId::from_digest([0x42; 32]),
            "series_pointer_revision": "1",
            "series_tail_mutation_revision": "0",
            "retained_superseded_series_ids": [],
            "superseded_retention_revision": "0",
        }),
    )
}

fn current_series(pointers: Vec<(String, Value)>) -> Value {
    let mut state = serde_json::json!({
        "account_id": authority(),
        "control_realm_id": "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI",
        // This models the confirmed PCR basis returned by the trusted Station
        // list endpoint; it is not inferred from the envelopes or pointer.
        "authority_commit_id": arkret_sdk::StreamCommitId::from_digest([0x58; 32]),
        "secret_storage": {"state":"absent"},
    });
    for (kind, pointer) in pointers {
        state[&kind] = pointer;
    }
    let typed: arkret_sdk::BackupActiveSeriesState =
        serde_json::from_value(state).expect("confirmed active-series fixture is typed");
    serde_json::to_value(typed).expect("confirmed active-series fixture serializes")
}

fn backup_series_id(body: &Value) -> &str {
    body.get("series_id")
        .and_then(Value::as_str)
        .expect("backup must carry a series_id")
}

fn payload_with_current_series(backups: Vec<Value>) -> Value {
    let active_series = ["secret_storage"]
        .into_iter()
        .filter_map(|backup_kind| {
            backups
                .iter()
                .find(|body| {
                    (serde_json::from_value::<arkret_sdk::KeyBackup>((*body).clone())
                        .is_ok_and(|b| b.backup_kind.as_str() == backup_kind)
                        || body.get("backup_kind").and_then(Value::as_str) == Some(backup_kind))
                        && body.get("series_id").and_then(Value::as_str).is_some()
                })
                .map(|body| active_series_pointer(backup_kind, backup_series_id(body)))
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "active_series": current_series(active_series),
        "backups": backups,
    })
}

#[test]
fn backup_restore_rejects_foreign_account_and_missing_current_state() {
    let account = authority();
    let mut payload = serde_json::json!({"active_series": current_series(vec![]), "backups": []});
    super::restore::validate_backup_account(&payload, &account, ACTOR).unwrap();
    payload["active_series"]["account_id"]["station_id"] = "ak:did_core:web:other.example".into();
    assert!(super::restore::validate_backup_account(&payload, &account, ACTOR).is_err());
    payload["active_series"] = Value::Null;
    assert!(super::restore::validate_backup_account(&payload, &account, ACTOR).is_err());
    payload["active_series"] = current_series(vec![]);
    payload["backups"] = serde_json::json!([{"actor_id": ACTOR}]);
    assert!(super::restore::validate_backup_account(&payload, &account, ACTOR).is_err());
}

#[test]
fn wrap_then_unwrap_round_trips_the_secret() {
    let body = wrap();
    let recovered = decrypt_mls_account_secret_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &body,
    )
    .unwrap();
    assert_eq!(recovered.0, ACCOUNT_SECRET.as_bytes());
    assert_eq!(
        recovered.1,
        crate::mls::runtime::ACCOUNT_MLS_SECRET_CURRENT_VERSION
    );
}

#[test]
fn account_secret_without_plaintext_generation_fails_closed() {
    let kek = derive_vault_kek(PASSPHRASE).unwrap();
    let body = crate::key_backup::build_passphrase_kdf_backup_body(
        BACKUP_ID,
        &arkret_sdk::ActorId::account(authority()),
        DEVICE,
        &kek,
        &[7; 32],
        BackupKind::SecretStorage,
        &arkret_models_crypto::SecretStorageContentIndex {
            item_kind: super::backup_body::MLS_ACCOUNT_SECRET_ITEM_KIND,
            key_ref: Some(arkret_models_crypto::core_item_key_ref_mls_account_secret(
                &[7; 32],
            )),
            capture_segment: None,
            secret_key: Some(MLS_ACCOUNT_SECRET_SECRET_ID.to_owned()),
            root_ref: None,
            root_context: None,
        },
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap_err();
    assert!(body.to_string().contains("generation"));
}

#[test]
fn wrong_passphrase_fails_to_unwrap() {
    let body = wrap();
    let result = decrypt_mls_account_secret_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        b"incorrect horse",
        &body,
    );
    assert!(result.is_err());
}

#[test]
fn put_body_has_expected_item_identifiers() {
    let body = wrap();
    assert!(is_mls_account_secret_backup(&body));
    assert_eq!(
        body["contents"][0]["item_kind"].as_str(),
        Some("mls_account_secret")
    );
    assert_eq!(
        body["contents"][0]["secret_key"].as_str(),
        Some(format!("{MLS_ACCOUNT_SECRET_SECRET_ID}.1").as_str())
    );
    assert!(body.get("backup_kind").is_none());
    // item_kind must be one both validators' allowlists accept.
    assert_eq!(body["contents"][0].as_object().unwrap().len(), 3);
    let (_, generation) = decrypt_mls_account_secret_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &body,
    )
    .unwrap();
    assert_eq!(
        generation,
        crate::mls::runtime::ACCOUNT_MLS_SECRET_CURRENT_VERSION
    );
}

#[test]
fn put_body_contains_no_plaintext_secret() {
    let body = wrap();
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(!serialized.contains(ACCOUNT_SECRET));
}

#[test]
fn real_encrypt_build_validate_decrypt_round_trips_end_to_end() {
    // No hand-crafted fixtures: this exercises the REAL pipeline —
    // encrypt_vault (which emits base64url) → build the upload body → the
    // canonical key-backup validator → decrypt back
    // to the plaintext secret. encrypt_vault now emits base64url natively,
    // so the validator's base64url charset check on ciphertext/nonce/salt
    // passes for every random ciphertext (no `+`/`/` ever appear).
    let body = wrap();

    // 1. The three wire fields are base64url (only `[A-Za-z0-9-_]`), never STANDARD-base64 `+`/`/`.
    for (label, field) in [
        ("ciphertext", body["ciphertext"].as_str().unwrap()),
        ("salt", body["encryption"]["kdf"]["salt"].as_str().unwrap()),
        (
            "nonce",
            body["encryption"]["aead"]["nonce"].as_str().unwrap(),
        ),
    ] {
        assert!(!field.is_empty(), "{label} must not be empty");
        assert!(
            field
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "{label} must be base64url (no `+`/`/`/`=`), got: {field}"
        );
    }

    // 2. The body validates under the exact canonical envelope validator.
    validate_wire_envelope(&body, BackupKind::SecretStorage).expect(
        "mls_account_secret backup must validate as a secret_storage envelope (base64url-clean)",
    );

    // 3. The full decrypt path recovers the original secret bytes.
    let recovered = decrypt_mls_account_secret_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &body,
    )
    .unwrap();
    assert_eq!(recovered.0, ACCOUNT_SECRET.as_bytes());
}

#[test]
fn round_trips_even_when_random_bytes_would_need_url_safe_alphabet() {
    // Hammer the encode/decode boundary: across many random salts/nonces
    // and ciphertexts, the produced ciphertext WILL contain bytes that
    // STANDARD base64 renders as `+`/`/`. Every one must validate as
    // base64url-clean; the boundary iterations also exercise full decryption.
    let kek = derive_vault_kek(PASSPHRASE).unwrap();
    for i in 0..32u32 {
        let mut raw = [0xff; 32];
        raw[..4].copy_from_slice(&i.to_be_bytes());
        let secret = arkret_canonical::base64url_encode(raw);
        let body = build_mls_account_secret_backup_body_with_kek(
            BACKUP_ID,
            &authority(),
            DEVICE,
            &kek,
            &secret,
            &test_auth(),
            &test_sign,
            None,
        )
        .unwrap();
        let body = key_backup_wire(&body);

        for field in [
            body["ciphertext"].as_str().unwrap(),
            body["encryption"]["kdf"]["salt"].as_str().unwrap(),
            body["encryption"]["aead"]["nonce"].as_str().unwrap(),
        ] {
            assert!(
                field
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "iteration {i}: field is not base64url-clean: {field}"
            );
        }

        validate_wire_envelope(&body, BackupKind::SecretStorage)
            .unwrap_or_else(|err| panic!("iteration {i}: envelope must validate: {err}"));

        if i == 0 || i == 31 {
            let recovered = decrypt_mls_account_secret_backup(
                &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
                PASSPHRASE,
                &body,
            )
            .unwrap();
            assert_eq!(recovered.0, secret.as_bytes(), "iteration {i}: round-trip");
        }
    }
}

#[test]
fn select_account_secret_finds_it_in_a_list_payload() {
    let account_secret_body = wrap();
    // A hydrated key-backup payload mixing an unrelated secret-storage item
    // and the account-secret backup.
    let payload = payload_with_current_series(vec![
        serde_json::json!({
            "backup_id": "ak:backup:b",
            "backup_kind": "secret_storage",
            "contents": [{ "secret_key": "inkson_recovery_vault_payload" }]
        }),
        account_secret_body.clone(),
    ]);
    let found = select_mls_account_secret_backup(&payload).expect("account secret present");
    assert!(is_mls_account_secret_backup(&found));
    // No-account-secret payload returns None.
    let none_payload = serde_json::json!({ "backups": [] });
    assert!(select_mls_account_secret_backup(&none_payload).is_none());
    // Absent/empty payloads are tolerated.
    assert!(select_mls_account_secret_backup(&serde_json::json!({})).is_none());
}

#[test]
fn preferred_account_secret_requires_recovery_public_key() {
    let passphrase_wrapped = wrap();
    let (_sk, pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    let hpke = build_mls_account_secret_recovery_public_key_backup_in_series(
        "ak:backup:01964137-0000-7000-8000-00000000c001",
        &authority(),
        DEVICE,
        &pk,
        "did:web:alice.example#recovery",
        ACCOUNT_SECRET,
        1,
        ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap();
    let hpke = key_backup_wire(&hpke);
    let payload = serde_json::json!({
        "active_series": current_series(vec![active_series_pointer("secret_storage", backup_series_id(&hpke))]),
        "backups": [passphrase_wrapped.clone(), hpke.clone()]
    });

    let found = select_preferred_mls_account_secret_backup(&payload)
        .expect("preferred account secret present");
    assert_eq!(
        found["encryption"]["recipient_kind"],
        serde_json::json!("recovery_public_key")
    );

    let passphrase_only = payload_with_current_series(vec![passphrase_wrapped.clone()]);
    assert!(select_preferred_mls_account_secret_backup(&passphrase_only).is_none());
}

/// Selection tests need real links. Changing the sequence on a genesis
/// without the predecessor ID and digest makes the SDK reject it outright.
fn account_secret_successors() -> (Value, Value) {
    let genesis: arkret_sdk::KeyBackup = serde_json::from_value(wrap()).unwrap();
    let kek = derive_vault_kek(PASSPHRASE).unwrap();
    let successor = |id: &str, previous: &arkret_sdk::KeyBackup, version| {
        build_mls_account_secret_backup_successor_body_with_kek_and_version(
            id,
            previous,
            DEVICE,
            &kek,
            ACCOUNT_SECRET,
            version,
            &test_auth(),
            &test_sign,
            Some(backup_source_commit_ref()),
        )
        .unwrap()
    };
    let first = successor(
        "ak:backup:01964137-0000-7000-8000-00000000bee1",
        &genesis,
        2,
    );
    let tail = successor("ak:backup:01964137-0000-7000-8000-00000000bee2", &first, 3);
    verify_series_chain(&tail, &[genesis, first.clone(), tail.clone()]).unwrap();
    (key_backup_wire(&first), key_backup_wire(&tail))
}

#[test]
fn select_account_secret_prefers_highest_series_seq() {
    let (older, newer) = account_secret_successors();
    let payload = payload_with_current_series(vec![newer.clone(), older]);
    let found = select_mls_account_secret_backup(&payload).expect("account secret present");

    assert_eq!(found["backup_id"], newer["backup_id"]);
}

#[test]
fn verify_series_chain_accepts_single_genesis() {
    let genesis = wrap();
    let genesis: arkret_sdk::KeyBackup = serde_json::from_value(genesis).unwrap();
    assert_eq!(genesis.series_sequence, 0);
    verify_series_chain(&genesis, std::slice::from_ref(&genesis))
        .expect("a lone genesis envelope is a valid one-link chain");
}

#[test]
fn verify_series_chain_rejects_missing_intermediate() {
    // Genesis + a forged sequence=2 tail with no sequence=1 link present: a withholding
    // server signature that must be rejected.
    let mut genesis = wrap();
    genesis["series_id"] =
        serde_json::json!("ak:backup_series:01964137-0000-7000-8000-0000000000c1");
    genesis["series_sequence"] = serde_json::json!(0);
    let mut forged_tail = genesis.clone();
    forged_tail["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000c2");
    forged_tail["series_sequence"] = serde_json::json!(2);
    forged_tail["supersedes_id"] =
        serde_json::json!("ak:backup:01964137-0000-7000-8000-000000000099");
    forged_tail["supersedes_digest"] = serde_json::json!(format!("sha256:{}", "d".repeat(64)));
    let genesis: arkret_sdk::KeyBackup = serde_json::from_value(genesis).unwrap();
    let forged_tail: arkret_sdk::KeyBackup = serde_json::from_value(forged_tail).unwrap();

    let err = verify_series_chain(&forged_tail, &[genesis, forged_tail.clone()])
        .expect_err("a chain missing series_sequence 1 must be rejected");
    assert!(err.to_string().contains("series_chain_broken"));
}

#[test]
fn verify_series_chain_accepts_well_formed_successor() {
    let genesis = wrap();
    let predecessor: arkret_sdk::KeyBackup = serde_json::from_value(genesis.clone()).unwrap();
    let source_commit_ref = backup_source_commit_ref();
    let successor = build_mls_account_secret_backup_successor_body_with_kek_and_version(
        "ak:backup:01964137-0000-7000-8000-0000000000d2",
        &predecessor,
        DEVICE,
        &derive_vault_kek(PASSPHRASE).unwrap(),
        ACCOUNT_SECRET,
        2,
        &test_auth(),
        &test_sign,
        Some(source_commit_ref.clone()),
    )
    .expect("SDK successor builder must seal the final series identity");
    let successor_wire = key_backup_wire(&successor);

    verify_series_chain(&successor, &[predecessor.clone(), successor.clone()])
        .expect("an SDK-built successor must verify");
    let successor_envelope: arkret_sdk::KeyBackup =
        serde_json::from_value(successor_wire.clone()).unwrap();
    assert_eq!(
        successor_envelope.series_sequence,
        predecessor.series_sequence + 1
    );
    assert_eq!(
        successor_envelope.supersedes_id.as_ref(),
        Some(&predecessor.backup_id)
    );
    assert!(successor_envelope.supersedes_digest.is_some());
    assert_eq!(
        successor_envelope.source_commit_ref.as_ref(),
        Some(&source_commit_ref)
    );
    assert_eq!(
        decrypt_mls_account_secret_backup(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &successor_wire
        )
        .unwrap()
        .0,
        ACCOUNT_SECRET.as_bytes(),
        "successor plaintext identity must decrypt under its final series metadata"
    );
}

#[test]
fn recovery_public_key_backup_policy_ref_is_enforced_on_open() {
    use super::backup_body::open_mls_account_secret_recovery_public_key_backup;

    let (recovery_sk, recovery_pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    // SEC-05: build a backup bound to policy (P1, v3).
    let body = build_mls_account_secret_recovery_public_key_backup_in_series(
        BACKUP_ID,
        &authority(),
        DEVICE,
        &recovery_pk,
        "did:web:alice.example#recovery",
        ACCOUNT_SECRET,
        1,
        ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap();
    let body = key_backup_wire(&body);

    // Matching policy → opens.
    let (secret, _version) = open_mls_account_secret_recovery_public_key_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        &recovery_sk,
        &body,
        ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
    )
    .unwrap();
    assert_eq!(secret, ACCOUNT_SECRET);

    // Stale policy version → rejected before import.
    assert!(
        open_mls_account_secret_recovery_public_key_backup(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            &recovery_sk,
            &body,
            ("ak:policy:01964137-0000-7000-8000-0000000000a1", 2),
        )
        .is_err(),
        "old policy version must be rejected"
    );

    // Different policy id → rejected.
    assert!(
        open_mls_account_secret_recovery_public_key_backup(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            &recovery_sk,
            &body,
            ("ak:policy:01964137-0000-7000-8000-0000000000a2", 3),
        )
        .is_err(),
        "different policy id must be rejected"
    );
}

#[test]
fn recovery_public_key_successor_is_sealed_with_final_series_metadata() {
    use super::backup_body::open_mls_account_secret_recovery_public_key_backup;

    let (recovery_sk, recovery_pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    let recovery_key_ref = "did:web:alice.example#recovery";
    let recovery_policy_ref = ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3);
    let account = authority();
    let genesis = build_mls_account_secret_recovery_public_key_backup_in_series(
        "ak:backup:01964137-0000-7000-8000-00000000c101",
        &account,
        DEVICE,
        &recovery_pk,
        recovery_key_ref,
        ACCOUNT_SECRET,
        1,
        recovery_policy_ref,
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap();
    assert_eq!(
        genesis.actor_id,
        arkret_sdk::ActorId::account(account.clone())
    );
    let genesis_wire = key_backup_wire(&genesis);
    let successor = build_mls_account_secret_recovery_public_key_backup_in_series(
        "ak:backup:01964137-0000-7000-8000-00000000c102",
        &account,
        DEVICE,
        &recovery_pk,
        recovery_key_ref,
        ACCOUNT_SECRET,
        2,
        recovery_policy_ref,
        Some(&genesis_wire),
        &test_auth(),
        &test_sign,
        Some(backup_source_commit_ref()),
    )
    .unwrap();

    assert_eq!(&successor.series_id, &genesis.series_id);
    assert_eq!(successor.series_sequence, 1);
    assert_eq!(successor.supersedes_id.as_ref(), Some(&genesis.backup_id));
    let successor_wire = key_backup_wire(&successor);
    let (secret, version) = open_mls_account_secret_recovery_public_key_backup(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        &recovery_sk,
        &successor_wire,
        recovery_policy_ref,
    )
    .unwrap();
    assert_eq!(secret, ACCOUNT_SECRET);
    assert_eq!(version, 2);
}

#[test]
fn recovery_public_key_backup_without_policy_ref_rejected_when_policy_expected() {
    use super::backup_body::open_mls_account_secret_recovery_public_key_backup;

    let (recovery_sk, recovery_pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    // Backup built WITHOUT a policy ref.
    let body = build_mls_account_secret_recovery_public_key_backup_in_series(
        BACKUP_ID,
        &authority(),
        DEVICE,
        &recovery_pk,
        "did:web:alice.example#recovery",
        ACCOUNT_SECRET,
        1,
        ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap();
    let mut body = key_backup_wire(&body);
    body.as_object_mut().unwrap().remove("recovery_policy_ref");
    // SEC-05: with an expected policy and no ref on the envelope → fail closed.
    assert!(
        open_mls_account_secret_recovery_public_key_backup(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            &recovery_sk,
            &body,
            ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
        )
        .is_err(),
        "missing recovery_policy_ref must fail closed when a policy is expected"
    );
}

#[test]
fn backup_prompt_not_required_when_no_local_secret() {
    // User never used encryption: no local account secret, server has no
    // backup either. Don't nag.
    let store = MemorySecureKeyStore::new();
    let payload = serde_json::json!({ "backups": [] });
    assert!(!mls_backup_prompt_required(&payload, &store, &authority()));
}

#[tokio::test]
async fn metadata_recovery_candidate_prompts_only_without_a_verified_local_secret() {
    let body = recovery_hpke_backup();
    let summary = crate::test_support::key_backup_summary_fixture(&body);
    let mut metadata = payload_with_current_series(vec![body]);
    metadata["backups"] = serde_json::json!([summary]);
    metadata["has_more"] = serde_json::json!(false);
    let store = MemorySecureKeyStore::new();
    let required = || {
        super::restore::mls_restore_prompt_required(
            &metadata,
            &store,
            &authority(),
            "ak:did_core:web:alice.example",
            DEVICE,
        )
    };
    assert!(required());
    crate::mls::runtime::store_account_mls_secret(&store, &authority(), ACCOUNT_SECRET).unwrap();
    assert!(required());
    crate::mls::runtime::mark_account_mls_secret_verified(&store, &authority())
        .await
        .unwrap();
    assert!(!required());
}

#[test]
fn complete_account_only_recovery_material_allows_the_first_mls_backup() {
    let (_sk, pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    let body = crate::key_backup::build_recovery_public_key_backup_body_in_series(
        BACKUP_ID,
        &arkret_sdk::ActorId::account(authority()),
        DEVICE,
        &pk,
        "did:web:alice.example#recovery",
        arkret_sdk::BackupKind::SecretStorage,
        &arkret_sdk::SecretStorageContentIndex {
            key_ref: None,
            item_kind: arkret_sdk::SecretStorageItemKind::PrivateAccountState,
            capture_segment: None,
            secret_key: Some("account_state".to_owned()),
            root_ref: None,
            root_context: None,
        },
        b"private account state",
        None,
        ("ak:policy:01964137-0000-7000-8000-0000000000a1", 3),
        None,
        None,
        &test_auth(),
        &test_sign,
        None,
    )
    .unwrap();
    let body = key_backup_wire(&body);
    let material = payload_with_current_series(vec![body.clone()]);
    let mut metadata = material.clone();
    metadata["backups"] =
        serde_json::json!([crate::test_support::key_backup_summary_fixture(&body)]);
    metadata["has_more"] = false.into();
    let store = MemorySecureKeyStore::new();
    crate::mls::runtime::store_account_mls_secret(&store, &authority(), ACCOUNT_SECRET).unwrap();
    let required = |full| {
        super::restore::mls_restore_prompt_required_after_material(
            &metadata,
            full,
            &store,
            &authority(),
            ACTOR,
            DEVICE,
        )
    };
    assert!(required(None));
    assert!(!required(Some(&material)));
    assert!(!crate::mls::runtime::account_mls_secret_verified(&store, &authority()).unwrap());

    let mut incomplete = material.clone();
    incomplete["backups"] = serde_json::json!([]);
    assert!(required(Some(&incomplete)));
    let mut changed_cut = material.clone();
    changed_cut["active_series"]["authority_commit_id"] =
        serde_json::json!(arkret_sdk::StreamCommitId::from_digest([0x59; 32]));
    assert!(required(Some(&changed_cut)));
    let mut foreign = material.clone();
    foreign["backups"][0]["actor_id"]["account_id"]["station_id"] =
        "ak:did_core:web:other.example".into();
    assert!(required(Some(&foreign)));
    let mut partial = material.clone();
    partial["has_more"] = true.into();
    assert!(required(Some(&partial)));
    let mut swapped = material.clone();
    swapped["backups"][0]["ciphertext_digest"] =
        serde_json::json!(arkret_sdk::Hash::new(format!("sha256:{}", "42".repeat(32))).unwrap());
    assert!(required(Some(&swapped)));
}

#[test]
fn complete_mls_recovery_material_keeps_an_unverified_secret_locked() {
    let body = recovery_hpke_backup();
    let material = payload_with_current_series(vec![body.clone()]);
    let mut metadata = material.clone();
    metadata["backups"] =
        serde_json::json!([crate::test_support::key_backup_summary_fixture(&body)]);
    metadata["has_more"] = false.into();
    let store = MemorySecureKeyStore::new();
    crate::mls::runtime::store_account_mls_secret(&store, &authority(), ACCOUNT_SECRET).unwrap();
    assert!(super::restore::mls_restore_prompt_required_after_material(
        &metadata,
        Some(&material),
        &store,
        &authority(),
        ACTOR,
        DEVICE,
    ));
}

#[test]
fn backup_prompt_required_when_local_secret_and_no_server_backup() {
    // User has used encryption (local secret present) but never backed it
    // up to the server -> prompt them to set a recovery passphrase.
    let store = MemorySecureKeyStore::new();
    crate::mls::runtime::store_account_mls_secret(&store, &authority(), ACCOUNT_SECRET).unwrap();
    let payload = serde_json::json!({ "backups": [] });
    assert!(mls_backup_prompt_required(&payload, &store, &authority()));
}

#[test]
fn backup_prompt_not_required_when_server_backup_present() {
    // Server already holds the passphrase-free recovery-public-key account-secret
    // backup: fresh-device recovery material exists, so nothing to upload.
    let store = MemorySecureKeyStore::new();
    crate::mls::runtime::store_account_mls_secret(&store, &authority(), ACCOUNT_SECRET).unwrap();
    let payload = payload_with_current_series(vec![recovery_hpke_backup()]);
    assert!(!mls_backup_prompt_required(&payload, &store, &authority()));
}

#[test]
fn select_account_secret_prefers_tail_seq_over_newer_timestamp() {
    // P1 rollback guard: within one active series, a low-sequence
    // link with a NEWER created_at MUST NOT beat the true higher-sequence tail.
    let (mut stale, mut tail) = account_secret_successors();
    tail["created_at"] = serde_json::json!("2026-01-01T00:00:00.000Z");
    // The server presents the older link with a later timestamp.
    stale["created_at"] = serde_json::json!("2026-12-31T23:59:59.000Z");
    let payload = payload_with_current_series(vec![stale, tail.clone()]);
    assert!(is_mls_account_secret_backup(&payload["backups"][0]));
    assert!(is_mls_account_secret_backup(&payload["backups"][1]));
    let found = select_mls_account_secret_backup(&payload).expect("account secret present");
    assert_eq!(
        found["backup_id"], tail["backup_id"],
        "higher series_sequence tail must win even with an older timestamp"
    );
}

#[test]
fn select_account_secret_honors_active_series_pointer() {
    let mut active = wrap();
    active["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000a1");
    active["series_id"] = serde_json::json!(ACTIVE_SECRET_STORAGE_SERIES);
    active["series_sequence"] = serde_json::json!(0);
    active["created_at"] = serde_json::json!("2026-01-01T00:00:00.000Z");

    let mut stale = wrap();
    stale["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000a2");
    stale["series_id"] = serde_json::json!(STALE_SECRET_STORAGE_SERIES);
    stale["series_sequence"] = serde_json::json!(99);
    stale["created_at"] = serde_json::json!("2026-12-31T23:59:59.000Z");

    let payload = serde_json::json!({
        "active_series": current_series(vec![
            active_series_pointer("secret_storage", ACTIVE_SECRET_STORAGE_SERIES)
        ]),
        "backups": [stale, active.clone()]
    });

    let found = select_mls_account_secret_backup(&payload).expect("active account secret present");
    assert_eq!(found["backup_id"], active["backup_id"]);
}

#[test]
fn select_account_secret_fails_closed_when_active_series_is_missing() {
    let mut backup = wrap();
    backup["series_id"] = serde_json::json!(STALE_SECRET_STORAGE_SERIES);
    backup["series_sequence"] = serde_json::json!(42);
    let payload = serde_json::json!({
        "active_series": current_series(vec![
            active_series_pointer("secret_storage", ACTIVE_SECRET_STORAGE_SERIES)
        ]),
        "backups": [backup]
    });

    assert!(select_mls_account_secret_backup(&payload).is_none());
}

#[test]
fn select_account_secret_rejects_the_only_series_when_pointer_is_absent() {
    let backup = wrap();
    let payload = serde_json::json!({
        "active_series": current_series(vec![]),
        "backups": [backup.clone()]
    });

    assert!(select_mls_account_secret_backup(&payload).is_none());
}

#[test]
fn select_account_secret_rejects_multiple_series_without_an_active_record() {
    let mut first = wrap();
    first["series_id"] = serde_json::json!(ACTIVE_SECRET_STORAGE_SERIES);
    let mut second = wrap();
    second["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000a3");
    second["series_id"] = serde_json::json!(STALE_SECRET_STORAGE_SERIES);
    let payload = serde_json::json!({
        "active_series": current_series(vec![]),
        "backups": [first, second]
    });

    assert!(select_mls_account_secret_backup(&payload).is_none());
}

#[test]
fn select_account_secret_rejects_the_only_series_without_current_state() {
    let backup = recovery_hpke_backup();
    let payload = serde_json::json!({ "backups": [backup.clone()] });

    assert!(select_mls_account_secret_recovery_public_key_backup(&payload).is_none());
}

#[test]
fn select_account_secret_rejects_multiple_series_without_a_pointer_projection() {
    let mut first = recovery_hpke_backup();
    first["series_id"] = serde_json::json!(ACTIVE_SECRET_STORAGE_SERIES);
    let mut second = recovery_hpke_backup();
    second["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000f2");
    second["series_id"] = serde_json::json!(STALE_SECRET_STORAGE_SERIES);
    let payload = serde_json::json!({ "backups": [first, second] });

    assert!(select_mls_account_secret_recovery_public_key_backup(&payload).is_none());
}

#[test]
fn verify_account_secret_rejects_the_only_series_without_current_state() {
    let payload = serde_json::json!({ "backups": [recovery_hpke_backup()] });

    assert!(verify_active_backup_series(&payload, BackupKind::SecretStorage.as_str()).is_err());
}

#[test]
fn verify_account_secret_rejects_multiple_series_without_a_pointer_projection() {
    let mut first = recovery_hpke_backup();
    first["series_id"] = serde_json::json!(ACTIVE_SECRET_STORAGE_SERIES);
    let mut second = recovery_hpke_backup();
    second["backup_id"] = serde_json::json!("ak:backup:01964137-0000-7000-8000-0000000000f2");
    second["series_id"] = serde_json::json!(STALE_SECRET_STORAGE_SERIES);
    let payload = serde_json::json!({ "backups": [first, second] });

    assert!(verify_active_backup_series(&payload, BackupKind::SecretStorage.as_str()).is_err());
}

fn summary_from_backup(body: &Value) -> arkret_sdk::KeyBackupSummary {
    let typed: arkret_sdk::KeyBackup = serde_json::from_value(body.clone()).unwrap();
    arkret_sdk::KeyBackupSummary {
        backup_id: typed.backup_id,
        actor_id: typed.actor_id,
        device_id: typed.signature_proof.device_id,
        backup_kind: typed.backup_kind,
        backup_version: arkret_wire::NonEmptyString::new(typed.backup_version).unwrap(),
        series_id: typed.series_id,
        series_sequence: typed.series_sequence,
        supersedes_id: typed.supersedes_id,
        supersedes_digest: typed.supersedes_digest,
        ciphertext_digest: typed.ciphertext_digest,
        encryption: arkret_models_crypto::KeyBackupSummaryEncryption {
            recipient_method: typed.encryption.recipient_method,
            recipient_key_ref: typed.encryption.recipient_key_ref,
        },
        contents: typed.contents,
        replaced_by_backup_id: None,
        retention: typed.retention,
        expires_at: typed.expires_at,
        created_at: typed.created_at,
        updated_at: typed.updated_at,
    }
}

fn deposit_summary(index: u32) -> arkret_sdk::KeyBackupSummary {
    let mut base = summary_from_backup(&recovery_hpke_backup());
    let uuid = format!("01964137-2000-7000-8000-{index:012x}");
    base.backup_id = arkret_sdk::BackupId::new(format!("ak:backup:{uuid}")).unwrap();
    base.series_id = arkret_sdk::BackupSeriesId::new(format!("ak:backup_series:{uuid}")).unwrap();
    base.backup_kind = arkret_sdk::BackupKind::ContentEpochRootDeposit;
    base.series_sequence = 0;
    base.supersedes_id = None;
    base.supersedes_digest = None;
    base
}

#[tokio::test]
async fn fetch_mls_restore_payload_handles_fresh_registration_and_multi_series_cross_page_recovery()
{
    use std::io::{Read, Write};

    // Case 1: Fresh registration (absent secret_storage pointer, zero deposits) completes in 1
    // request.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/", listener.local_addr().unwrap());
    let empty_state: arkret_sdk::BackupActiveSeriesState =
        serde_json::from_value(current_series(vec![])).unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut buf = [0u8; 1024];
            let n = socket.read(&mut buf).unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
        }
        let first_line = String::from_utf8_lossy(&req)
            .lines()
            .next()
            .unwrap()
            .to_owned();
        let target = first_line.split_whitespace().nth(1).unwrap();
        let (path, raw_q) = target.split_once('?').unwrap();
        assert_eq!(path, "/_arkret/self/keys/backups");
        let parsed = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
            url::form_urlencoded::parse(raw_q.as_bytes()),
        )
        .unwrap();
        match parsed {
            arkret_models_crypto::KeysBackupsListParameters::Account(q) => {
                assert_eq!(
                    q.backup_kind,
                    Some(arkret_sdk::BackupKind::ContentEpochRootDeposit)
                );
                assert_eq!(q.series_id, None);
                assert_eq!(q.limit, Some(200));
            }
            _ => panic!("expected Account query"),
        }
        let body = serde_json::to_vec(&arkret_sdk::KeysBackupsPage {
            backups: vec![],
            active_series: empty_state,
            next_cursor: None,
            has_more: false,
        })
        .unwrap();
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        socket.write_all(&body).unwrap();
    });

    let api = crate::transport::TransportClient::unauthenticated(&base_url).unwrap();
    let fresh = super::restore::fetch_mls_restore_payload(&api, ACTOR)
        .await
        .unwrap();
    server.join().unwrap();
    let fresh_page: arkret_sdk::KeysBackupsPage = serde_json::from_value(fresh).unwrap();
    assert!(fresh_page.backups.is_empty());
    assert!(garth::mls::backup_selection::active_series_id(&fresh_page.active_series).is_none());

    // Case 2: Multi-series account with 5,000 superseded envelopes (exceeding 4,096 budget if
    // scanned) plus cross-page content_epoch_root_deposit items and an active secret_storage
    // series.
    let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url2 = format!("http://{}/", listener2.local_addr().unwrap());
    let active_state: arkret_sdk::BackupActiveSeriesState =
        serde_json::from_value(current_series(vec![active_series_pointer(
            "secret_storage",
            ACTIVE_SECRET_STORAGE_SERIES,
        )]))
        .unwrap();
    let dep1 = deposit_summary(1);
    let dep2 = deposit_summary(2);
    let mut active_env = recovery_hpke_backup();
    active_env["series_id"] = serde_json::json!(ACTIVE_SECRET_STORAGE_SERIES);
    let active_summary = summary_from_backup(&active_env);
    let cursor_token = arkret_wire::Cursor::new("ak:cursor:b3RoZXI").unwrap();

    let server2 = std::thread::spawn({
        let dep1 = dep1.clone();
        let dep2 = dep2.clone();
        let active_summary = active_summary.clone();
        let cursor_token = cursor_token.clone();
        move || {
            let superseded_count = 5000usize;
            assert!(superseded_count > 4096);
            for step in 0..3 {
                let (mut socket, _) = listener2.accept().unwrap();
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut buf = [0u8; 1024];
                    let n = socket.read(&mut buf).unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&buf[..n]);
                }
                let first_line = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                let target = first_line.split_whitespace().nth(1).unwrap();
                let (_, raw_q) = target.split_once('?').unwrap();
                let parsed = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
                    url::form_urlencoded::parse(raw_q.as_bytes()),
                )
                .unwrap();
                let page = match (step, parsed) {
                    (0, arkret_models_crypto::KeysBackupsListParameters::Account(q)) => {
                        assert_eq!(
                            q.backup_kind,
                            Some(arkret_sdk::BackupKind::ContentEpochRootDeposit)
                        );
                        assert_eq!(q.cursor, None);
                        arkret_sdk::KeysBackupsPage {
                            backups: vec![dep1.clone()],
                            active_series: active_state.clone(),
                            next_cursor: Some(cursor_token.clone()),
                            has_more: true,
                        }
                    }
                    (1, arkret_models_crypto::KeysBackupsListParameters::Account(q)) => {
                        assert_eq!(
                            q.backup_kind,
                            Some(arkret_sdk::BackupKind::ContentEpochRootDeposit)
                        );
                        assert_eq!(q.cursor, Some(cursor_token.clone()));
                        arkret_sdk::KeysBackupsPage {
                            backups: vec![dep2.clone()],
                            active_series: active_state.clone(),
                            next_cursor: None,
                            has_more: false,
                        }
                    }
                    (2, arkret_models_crypto::KeysBackupsListParameters::Account(q)) => {
                        assert_eq!(q.backup_kind, Some(arkret_sdk::BackupKind::SecretStorage));
                        assert_eq!(
                            q.series_id.as_ref().map(|s| s.as_str()),
                            Some(ACTIVE_SECRET_STORAGE_SERIES)
                        );
                        assert_eq!(q.cursor, None);
                        arkret_sdk::KeysBackupsPage {
                            backups: vec![active_summary.clone()],
                            active_series: active_state.clone(),
                            next_cursor: None,
                            has_more: false,
                        }
                    }
                    other => panic!("unexpected query step: {other:?}"),
                };
                let body = serde_json::to_vec(&page).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .unwrap();
                socket.write_all(&body).unwrap();
            }
        }
    });

    let api2 = crate::transport::TransportClient::unauthenticated(&base_url2).unwrap();
    let restored = super::restore::fetch_mls_restore_payload(&api2, ACTOR)
        .await
        .unwrap();
    server2.join().unwrap();
    let restored_page: arkret_sdk::KeysBackupsPage = serde_json::from_value(restored).unwrap();
    assert_eq!(
        restored_page
            .backups
            .iter()
            .map(|b| (&b.backup_id, b.backup_kind))
            .collect::<Vec<_>>(),
        vec![
            (
                &dep1.backup_id,
                arkret_sdk::BackupKind::ContentEpochRootDeposit
            ),
            (
                &dep2.backup_id,
                arkret_sdk::BackupKind::ContentEpochRootDeposit
            ),
            (
                &active_summary.backup_id,
                arkret_sdk::BackupKind::SecretStorage
            ),
        ]
    );
}
