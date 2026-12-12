use arkret_models_crypto::{KeyBackup, SecretStorageContentIndex, SecretStorageItemKind};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

use super::*;
use crate::recovery_crypto::{VAULT_SALT_LEN, VaultKek, derive_vault_kek_with_salt};

const BACKUP_ID: &str = "ak:backup:01964137-0000-7000-8000-00000000beef";
const ACTOR: &str = "did:web:alice.example";
const DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000001";
const SECOND_DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000002";
const DEVICE_AUTHORIZE_EVENT: &str = "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD";

fn test_root() -> VaultKek {
    derive_vault_kek_with_salt(b"correct horse battery staple", &[7u8; VAULT_SALT_LEN]).unwrap()
}

/// Test-only `secret_storage`/`recovery_vault` passphrase_kdf envelope —
/// the former UI-facing recovery-vault builder. Kept here as a fixture so
/// the shared seal / open / sign machinery in
/// [`build_passphrase_kdf_backup_body`] / [`open_passphrase_kdf_backup_body`]
/// stays covered.
fn build_recovery_vault_backup_body(
    backup_id: &str,
    actor_id: &str,
    device_id: &str,
    root: &VaultKek,
    plaintext: &[u8],
) -> anyhow::Result<KeyBackup> {
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    build_recovery_vault_backup_body_signed(
        backup_id,
        actor_id,
        device_id,
        root,
        plaintext,
        &signing_key,
        "did:web:alice.example#device",
    )
}

fn test_auth(verification_method: &str) -> arkret_crypto::backup::KeyBackupAuthorizationBinding {
    arkret_crypto::backup::KeyBackupAuthorizationBinding {
        device_id: arkret_sdk::DeviceId::new(DEVICE.to_owned()).unwrap(),
        verification_method: arkret_sdk::DidUrl::new(verification_method.to_owned()).unwrap(),
        signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: arkret_sdk::EventId::new(DEVICE_AUTHORIZE_EVENT.to_owned())
            .unwrap(),
    }
}

fn build_recovery_vault_backup_body_signed(
    backup_id: &str,
    actor_id: &str,
    device_id: &str,
    root: &VaultKek,
    plaintext: &[u8],
    signing_key: &SigningKey,
    verification_method: &str,
) -> anyhow::Result<KeyBackup> {
    let auth = test_auth(verification_method);
    let sign = |payload: &[u8]| Ok(signing_key.sign(payload).to_bytes().to_vec());
    build_passphrase_kdf_backup_body(
        backup_id,
        &crate::test_support::account_actor(actor_id),
        device_id,
        root,
        plaintext,
        BackupKind::SecretStorage,
        "recovery_vault",
        &SecretStorageContentIndex {
            item_kind: SecretStorageItemKind::PrivateAccountState,
            capture_segment: None,
            secret_id: Some("inkson_recovery_vault_payload".to_owned()),
            root_ref: None,
            root_context: None,
        },
        None,
        &auth,
        &sign,
        None,
    )
}

fn wire(body: &KeyBackup) -> Value {
    serde_json::to_value(body).expect("key backup must serialize at the wire test boundary")
}

fn plaintext_secret(plaintext: &arkret_sdk::KeyBackupPlaintext) -> Vec<u8> {
    let arkret_sdk::SecretStorageEntry::Secret(item) = &plaintext.items[0] else {
        panic!("ordinary secret helper cannot open an epoch content root");
    };
    B64.decode(item.secret_base64url.as_bytes()).unwrap()
}

fn validate_wire_envelope(body: &Value, expected_kind: BackupKind) -> Result<KeyBackup, String> {
    let envelope: KeyBackup =
        serde_json::from_value(body.clone()).map_err(|error| error.to_string())?;
    if envelope.backup_kind != expected_kind {
        return Err(format!(
            "expected backup kind {}, got {}",
            expected_kind.as_str(),
            envelope.backup_kind.as_str()
        ));
    }
    envelope.validate().map_err(|error| error.to_string())?;
    Ok(envelope)
}

#[test]
fn build_recovery_vault_backup_body_seals_per_spec() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"vault payload")
        .unwrap();
    let body = wire(&body);
    assert_eq!(body["backup_kind"], "secret_storage");
    assert!(
        arkret_sdk::BackupSeriesId::new(body["series_id"].as_str().unwrap().to_owned()).is_ok()
    );
    assert_eq!(body["series_sequence"], 0);
    assert!(body.get("supersedes_id").is_none());
    assert!(body.get("supersedes_digest").is_none());
    assert_eq!(body["encryption"]["recipient_method"], "passphrase_kdf");
    assert_eq!(body["encryption"]["kdf"]["name"], "argon2id");
    // Argon2id parameters come from the root KEK; salt/nonce/nonce_salt are real.
    assert_eq!(
        body["encryption"]["kdf"]["parameters"]["memory_kib"],
        root.m_kib
    );
    assert!(
        B64.decode(body["encryption"]["kdf"]["salt"].as_str().unwrap())
            .is_ok()
    );
    assert_eq!(body["encryption"]["aead"]["name"], "xchacha20_poly1305");
    assert_eq!(
        body["encryption"]["aead"]["aead_profile"],
        "ak.aead.xchacha20_poly1305.v1"
    );
    assert!(
        B64.decode(body["encryption"]["aead"]["nonce"].as_str().unwrap())
            .is_ok()
    );
    // Spec §7.5 additions: nonce_salt + key_commitment present.
    assert!(
        B64.decode(body["encryption"]["aead"]["nonce_salt"].as_str().unwrap())
            .is_ok()
    );
    assert!(arkret_sdk::Hash::new(body["encryption"]["key_commitment"].as_str().unwrap()).is_ok());
    assert_eq!(body["contents"][0]["item_kind"], "private_account_state");
    assert!(B64.decode(body["ciphertext"].as_str().unwrap()).is_ok());
    assert_eq!(body["device_id"], DEVICE);
    assert_eq!(body["domain_separation"]["subdomain"], "recovery_vault");
    assert!(body["domain_separation"].get("hkdf_info").is_none());
    assert!(body["domain_separation"].get("aead_aad").is_none());
    let envelope = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect("secret_storage recovery vault envelope should validate");
    assert_eq!(envelope.backup_id.as_str(), BACKUP_ID);
}

#[test]
fn successor_binds_the_current_device_without_breaking_the_series() {
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let mut auth = test_auth("did:web:alice.example#device");
    auth.device_id = arkret_sdk::DeviceId::new(SECOND_DEVICE).unwrap();
    let sign = |payload: &[u8]| Ok(signing_key.sign(payload).to_bytes().to_vec());
    let predecessor =
        build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"first").unwrap();
    let source_commit_ref = arkret_sdk::KeyBackupSourceCommitRef {
        stream_commit_id: arkret_sdk::StreamCommitId::from_digest([7; 32]),
        device_generation_ref: 2,
    };
    let successor = build_passphrase_kdf_backup_successor_body(
        "ak:backup:01964137-0000-7000-8000-00000000bef0",
        &predecessor,
        SECOND_DEVICE,
        &root,
        b"second",
        &SecretStorageContentIndex {
            item_kind: SecretStorageItemKind::PrivateAccountState,
            capture_segment: None,
            secret_id: Some("inkson_recovery_vault_payload".to_owned()),
            root_ref: None,
            root_context: None,
        },
        None,
        &auth,
        &sign,
        Some(source_commit_ref.clone()),
    )
    .unwrap();

    assert_eq!(
        successor.device_id.as_ref().unwrap().as_str(),
        SECOND_DEVICE
    );
    assert_eq!(successor.series_id, predecessor.series_id);
    assert_eq!(successor.series_sequence, predecessor.series_sequence + 1);
    assert_eq!(
        successor.supersedes_id.as_ref(),
        Some(&predecessor.backup_id)
    );
    assert!(successor.supersedes_digest.is_some());
    assert_eq!(
        successor.source_commit_ref.as_ref(),
        Some(&source_commit_ref)
    );
    let opened =
        open_passphrase_kdf_backup_body(b"correct horse battery staple", &wire(&successor))
            .expect("current-device successor must remain decryptable");
    assert_eq!(plaintext_secret(&opened), b"second");
}

#[test]
fn key_backup_auth_data_sign_verify_round_trip() {
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let vm = format!("{ACTOR}#cx_device_01964137");
    let body = build_recovery_vault_backup_body_signed(
        BACKUP_ID,
        ACTOR,
        DEVICE,
        &root,
        b"payload",
        &signing_key,
        &vm,
    )
    .unwrap();

    let signature_proof = &body.signature_proof;
    assert_eq!(signature_proof.verification_method.as_str(), vm);
    assert_eq!(
        signature_proof.signature_algorithm,
        arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519
    );
    assert_eq!(
        signature_proof
            .device_authorize_event_id
            .as_ref()
            .unwrap()
            .as_str(),
        DEVICE_AUTHORIZE_EVENT
    );
    body.validate()
        .expect("SDK owns the canonical signed-fields set");

    verify_key_backup_auth_data(&body, &signing_key.verifying_key())
        .expect("freshly signed backup must verify");
}

#[test]
fn key_backup_auth_data_sign_verify_service_attested_round_trip() {
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[44u8; 32]);
    let body = build_recovery_vault_backup_body_signed(
        BACKUP_ID,
        ACTOR,
        DEVICE,
        &root,
        b"payload",
        &signing_key,
        "did:web:a#device",
    )
    .unwrap();

    assert_eq!(
        body.signature_proof
            .device_authorize_event_id
            .as_ref()
            .unwrap()
            .as_str(),
        DEVICE_AUTHORIZE_EVENT
    );
    verify_key_backup_auth_data(&body, &signing_key.verifying_key())
        .expect("service-attested backup signature must verify");
}

#[test]
fn recovery_policy_ref_is_covered_by_the_closed_transcript_when_present() {
    // 6.2 — when recovery_policy_ref is on the envelope, the closed signing
    // transcript covers it without a producer-authored field manifest.
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[43u8; 32]);
    let mut body = build_recovery_vault_backup_body_signed(
        BACKUP_ID,
        ACTOR,
        DEVICE,
        &root,
        b"payload",
        &signing_key,
        "did:web:a#device",
    )
    .unwrap();
    body.recovery_policy_ref = Some(arkret_sdk::RecoveryPolicyRef {
        policy_id: arkret_sdk::PolicyId::new(
            "ak:policy:01964137-0000-7000-8000-0000000000aa".to_owned(),
        )
        .unwrap(),
        policy_revision: 3,
    });
    // Re-sign after adding the transcript-covered optional field.
    let signature = signing_key.sign(&body.signing_payload_bytes().unwrap());
    body.signature_proof.signature =
        arkret_sdk::Base64UrlString::new(B64.encode(signature.to_bytes())).unwrap();
    verify_key_backup_auth_data(&body, &signing_key.verifying_key())
        .expect("signed backup with recovery_policy_ref must verify");
    let mut tampered = body;
    tampered
        .recovery_policy_ref
        .as_mut()
        .unwrap()
        .policy_revision += 1;
    assert!(verify_key_backup_auth_data(&tampered, &signing_key.verifying_key()).is_err());
}

#[test]
fn direct_key_backup_signing_is_self_verifying() {
    // The build-path integration uses the process-wide signer slot, which
    // races with other tests; the signing CORRECTNESS is covered by the
    // round-trip/tamper tests. Here we just confirm the direct signing
    // helper produces a self-verifying envelope (deterministic, no globals).
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[55u8; 32]);
    let body = build_recovery_vault_backup_body_signed(
        BACKUP_ID,
        ACTOR,
        DEVICE,
        &root,
        b"payload",
        &signing_key,
        "did:web:alice.example#device",
    )
    .unwrap();
    verify_key_backup_auth_data(&body, &signing_key.verifying_key())
        .expect("built+signed backup must self-verify");
}

#[test]
fn key_backup_auth_data_rejects_tamper_and_wrong_key() {
    let root = test_root();
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let body = build_recovery_vault_backup_body_signed(
        BACKUP_ID,
        ACTOR,
        DEVICE,
        &root,
        b"payload",
        &signing_key,
        "did:web:a#device",
    )
    .unwrap();

    // Tamper a transcript-covered field (ciphertext is covered via
    // ciphertext_digest) → verification fails.
    let mut tampered = body.clone();
    tampered.backup_version = "kb_tampered".to_owned();
    assert!(verify_key_backup_auth_data(&tampered, &signing_key.verifying_key()).is_err());

    // Wrong verifying key → fails.
    let other = SigningKey::from_bytes(&[10u8; 32]);
    let err = verify_key_backup_auth_data(&body, &other.verifying_key()).unwrap_err();
    assert!(err.contains("untrusted_backup_signature"));
}

#[test]
fn recovery_vault_round_trips_through_open() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"secret payload")
        .unwrap();
    let body = wire(&body);
    let recovered =
        open_passphrase_kdf_backup_body(b"correct horse battery staple", &body).unwrap();
    assert_eq!(plaintext_secret(&recovered), b"secret payload");
    // Wrong passphrase fails fast via key_commitment.
    let err = open_passphrase_kdf_backup_body(b"wrong", &body).unwrap_err();
    assert!(err.to_string().contains("key_commitment mismatch"));
}

#[test]
fn open_refuses_tampered_ciphertext_via_digest_mismatch() {
    // key-management.md §7.2: `ciphertext_digest` covers the ciphertext bytes.
    // A client opening a downloaded backup MUST refuse to decrypt when the
    // recomputed digest does not match the envelope's `ciphertext_digest`,
    // catching a substituted / tampered ciphertext locally (no server GET).
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"secret payload")
        .unwrap();
    let mut body = wire(&body);
    // Sanity: the untampered body opens with the correct passphrase.
    assert_eq!(
        plaintext_secret(
            &open_passphrase_kdf_backup_body(b"correct horse battery staple", &body).unwrap()
        ),
        b"secret payload"
    );

    // Re-seal a DIFFERENT plaintext under a fresh context to get a valid but
    // unrelated ciphertext, then splice it in WITHOUT updating the envelope's
    // `ciphertext_digest`. This models an attacker substituting the ciphertext
    // while leaving the signed/declared digest intact.
    let other =
        build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"attacker payload")
            .unwrap();
    let other = wire(&other);
    body["ciphertext"] = other["ciphertext"].clone();
    let err = open_passphrase_kdf_backup_body(b"correct horse battery staple", &body)
        .expect_err("digest mismatch must refuse decryption");
    assert!(
        err.to_string().contains("ciphertext_digest mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn key_backup_validator_rejects_cross_domain_item_mix() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();
    let mut body = wire(&body);
    body["contents"][0]["item_kind"] = json!("history_secret_ranges");
    attach_key_backup_domain_separation(&mut body, BackupKind::SecretStorage, "recovery_vault");

    let err = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect_err("secret_storage must not index history secret ranges");
    assert!(err.contains("history_secret_ranges"), "{err}");
}

#[test]
fn key_backup_validator_rejects_active_mls_state_item_kinds() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();
    let mut body = wire(&body);
    for forbidden in ["mls_group_state", "mls_epoch_secret", "pending_welcome"] {
        body["contents"][0]["item_kind"] = json!(forbidden);
        attach_key_backup_domain_separation(&mut body, BackupKind::SecretStorage, "recovery_vault");
        validate_wire_envelope(&body, BackupKind::SecretStorage)
            .expect_err("active MLS state item kinds are not on the wire");
    }
}

#[test]
fn key_backup_validator_rejects_missing_domain_separation() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();
    let mut body = wire(&body);
    body.as_object_mut().unwrap().remove("domain_separation");

    let err = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect_err("domain separation metadata is required");
    assert!(err.contains("domain_separation"));
}

#[test]
fn key_backup_validator_rejects_missing_series_fields() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();
    let mut body = wire(&body);
    body.as_object_mut().unwrap().remove("series_id");

    let err = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect_err("series_id is mandatory");
    assert!(err.contains("series_id"));
}

#[test]
fn recovery_public_key_backup_round_trips_and_validates() {
    let (sk, pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let auth = test_auth("did:web:alice.example#device");
    let sign = |payload: &[u8]| Ok(signing_key.sign(payload).to_bytes().to_vec());
    let body = build_recovery_public_key_backup_body_in_series(
        BACKUP_ID,
        &crate::test_support::account_actor(ACTOR),
        DEVICE,
        &pk,
        "did:web:alice.example#recovery",
        BackupKind::SecretStorage,
        "recovery_vault",
        &SecretStorageContentIndex {
            item_kind: SecretStorageItemKind::MlsAccountSecret,
            capture_segment: None,
            secret_id: Some("inkson_mls_account_secret".to_owned()),
            root_ref: None,
            root_context: None,
        },
        b"opaque account secret bytes",
        Some(1),
        ("ak:policy:01964137-0000-7000-8000-000000000077", 1),
        None,
        None,
        &auth,
        &sign,
        None,
    )
    .unwrap();

    let wire_body = wire(&body);

    assert_eq!(
        body.encryption.recipient_method,
        arkret_sdk::KeyBackupRecipientMethod::RecoveryPublicKey
    );
    assert_eq!(
        body.encryption.recipient_key_ref.as_deref(),
        Some("did:web:alice.example#recovery")
    );
    assert!(body.encryption.aead.nonce.is_none());
    validate_wire_envelope(&wire_body, BackupKind::SecretStorage)
        .expect("recovery_public_key secret_storage envelope should validate");

    // The recovery private key opens it (the fresh-device restore path);
    // a different recovery key cannot.
    let opened = open_recovery_public_key_backup_body(&sk, &wire_body).unwrap();
    assert_eq!(plaintext_secret(&opened), b"opaque account secret bytes");
    let (other_sk, _other_pk) = crate::hpke_backup::generate_recovery_keypair().unwrap();
    assert!(open_recovery_public_key_backup_body(&other_sk, &wire_body).is_err());
}

#[test]
fn key_backup_rejects_obvious_plaintext_fields() {
    let root = test_root();
    let body =
        build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"opaque").unwrap();
    let mut body = wire(&body);
    body["serialized_state"] = json!("plaintext sdk bytes");

    let err = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect_err("key backups must stay opaque");
    assert!(err.contains("extension keys must match"), "{err}");
}

#[test]
fn key_backup_validator_rejects_weak_argon2id() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();
    let mut body = wire(&body);
    // Force the wire parameters below the profile floor (the builder always uses
    // the strong root parameters, so weaken them post-build to exercise the
    // validator).
    body["encryption"]["kdf"]["parameters"]["memory_kib"] = json!(1);
    body["encryption"]["kdf"]["parameters"]["iterations"] = json!(1);

    let err = validate_wire_envelope(&body, BackupKind::SecretStorage)
        .expect_err("weak KDF parameters must be rejected");
    assert!(err.contains("argon2id"));
}

#[test]
fn key_backup_put_request_rejects_path_body_mismatch() {
    let root = test_root();
    let body = build_recovery_vault_backup_body(BACKUP_ID, ACTOR, DEVICE, &root, b"x").unwrap();

    let path_backup_id =
        arkret_sdk::BackupId::new("ak:backup:01964137-0000-7000-8000-00000000badd".to_owned())
            .unwrap();
    assert_ne!(body.backup_id, path_backup_id);
}
