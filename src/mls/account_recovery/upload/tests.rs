use super::active_recovery_backup_recipient;

fn summary(body: &arkret_sdk::KeyBackup) -> arkret_sdk::KeyBackupSummary {
    crate::test_support::key_backup_summary_fixture(&serde_json::to_value(body).unwrap())
}

pub(super) fn sealed_chain() -> (Vec<arkret_sdk::KeyBackup>, arkret_sdk::KeysBackupsPage) {
    use ed25519_dalek::Signer as _;
    let account = crate::test_support::authority("did:web:alice.example");
    let device = "ak:device:01964137-0000-7000-8000-000000000001";
    let auth = arkret_crypto::backup::KeyBackupAuthorizationBinding {
        device_id: arkret_sdk::DeviceId::new(device).unwrap(),
        verification_method: arkret_sdk::DidUrl::new(format!("did:web:alice.example#{device}"))
            .unwrap(),
        signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [4; 32],
        ),
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let sign = |bytes: &[u8]| -> Result<Vec<u8>, arkret_crypto::KeyBackupError> {
        Ok(key.sign(bytes).to_bytes().to_vec())
    };
    let kek = crate::recovery_crypto::derive_vault_kek(b"correct horse battery staple").unwrap();
    let root = super::super::backup_body::build_mls_account_secret_backup_body_with_kek(
        "ak:backup:01964137-0000-7000-8000-00000000beef",
        &account,
        device,
        &kek,
        &arkret_canonical::base64url_encode([7; 32]),
        &auth,
        &sign,
        None,
    )
    .unwrap();
    let next = super::super::backup_body::build_mls_account_secret_backup_successor_body_with_kek_and_version(
        "ak:backup:01964137-0000-7000-8000-00000000cafe", &root, device, &kek,
        &arkret_canonical::base64url_encode([7;32]), 1, &auth, &sign, None,
    ).unwrap();
    let bodies = vec![root, next];
    for body in &bodies {
        crate::key_backup::verify_key_backup_auth_data(body, &key.verifying_key()).unwrap();
    }
    let list = arkret_sdk::KeysBackupsPage {
        backups: bodies.iter().map(summary).collect(),
        active_series: arkret_sdk::BackupActiveSeriesState {
            account_id: account,
            control_realm_id: arkret_sdk::RealmId::from_event_id(
                &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [3; 32]),
            ),
            authority_commit_id: arkret_sdk::StreamCommitId::from_digest([7; 32]),
            secret_storage: arkret_sdk::BackupActiveSeriesPointer::Active {
                current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
                active_series_id: bodies[0].series_id.clone(),
                series_pointer_revision: 1,
                series_tail_mutation_revision: 0,
            },
        },
        next_cursor: None,
        has_more: false,
    };
    (bodies, list)
}

#[test]
fn backup_signature_uses_original_authorization_without_current_device_freshness() {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;

    let (bodies, list) = sealed_chain();
    let account = &list.active_series.account_id;
    let reference = bodies[0]
        .signature_proof
        .device_authorize_event_id
        .as_ref()
        .unwrap();
    // These are signature/payload binding controls; only the production
    // bound GET/scan consumer qualifies an actual accepted PCR original.
    let original = |seed: u8| {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
            [seed; 32],
            "did:web:alice.example",
            "did:web:alice.example#device",
        );
        let root = arkret_sdk::ed25519_pubkey_to_did_key_multibase(
            &ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                .verifying_key()
                .to_bytes(),
        );
        let mut payload = crate::identity::principal_genesis::build_founding_authorize_payload(
            arkret_test_kit::endpoint_auth::generation_cert_with_hpke(
                account.clone(),
                bodies[0].signature_proof.device_id.clone().unwrap(),
                arkret_wire::DidUrl::new(format!("did:key:{root}#{root}")).unwrap(),
                [11; 32],
                [seed; 32],
                bodies[0].created_at - jiff::SignedDuration::from_hours(1),
                [12; 32],
            )
            .unwrap(),
            arkret_sdk::Did::new("did:web:alice.example").unwrap(),
            account.station_id.clone(),
            bodies[0].signature_proof.device_id.clone().unwrap(),
            format!(
                "did:key:{}",
                arkret_sdk::ed25519_pubkey_to_did_key_multibase(&key.verifying_key().to_bytes())
            ),
            crate::identity::did_key::encode_x25519_multibase(&[12; 32]),
            bodies[0].created_at - jiff::SignedDuration::from_hours(1),
            &signer,
        )
        .unwrap();
        payload.expires_at = Some(bodies[0].created_at + jiff::SignedDuration::from_secs(1));
        let input = payload.device_possession_signature_input(account).unwrap();
        payload.device_signature = arkret_sdk::SignatureMaterial::NonEmptyString(
            arkret_sdk::NonEmptyString::new(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(key.sign(&input).to_bytes()),
            )
            .unwrap(),
        );
        payload
    };
    let authorization = original(42);
    let verify = |body: &arkret_sdk::KeyBackup, payload: &arkret_sdk::DeviceAuthorizePayload| {
        super::super::current_basis::verify_envelope_authorization(
            body, account, reference, payload,
        )
    };
    assert!(
        bodies[0].source_commit_ref.is_none(),
        "optional source checkpoint is not invented"
    );
    assert!(
        authorization.expires_at.unwrap()
            < bodies[0].created_at + jiff::SignedDuration::from_hours((1) * 24)
    );
    verify(&bodies[0], &authorization)
        .expect("original signature remains valid at a later historical read");
    let other_ref = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9; 32]);
    assert!(
        super::super::current_basis::verify_envelope_authorization(
            &bodies[0],
            account,
            &other_ref,
            &authorization,
        )
        .unwrap_err()
        .to_string()
        .contains("historical authorization")
    );
    assert!(
        verify(&bodies[0], &original(43))
            .unwrap_err()
            .to_string()
            .contains("signature is invalid")
    );

    let mut wrong = authorization.clone();
    wrong.not_before = bodies[0].created_at + jiff::SignedDuration::from_millis(1);
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    wrong.device_signature = arkret_sdk::SignatureMaterial::NonEmptyString(
        arkret_sdk::NonEmptyString::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                key.sign(&wrong.device_possession_signature_input(account).unwrap())
                    .to_bytes(),
            ),
        )
        .unwrap(),
    );
    assert!(
        verify(&bodies[0], &wrong)
            .unwrap_err()
            .to_string()
            .contains("authorization window")
    );
    let mut wrong = authorization.clone();
    wrong.device_public_key_did = original(43).device_public_key_did;
    assert!(
        verify(&bodies[0], &wrong)
            .unwrap_err()
            .to_string()
            .contains("possession")
    );

    let mut wrong = bodies[0].clone();
    let key_did = authorization.device_public_key_did.as_str();
    wrong.signature_proof.verification_method = arkret_sdk::DidUrl::new(format!(
        "{key_did}#{}",
        key_did.strip_prefix("did:key:").unwrap(),
    ))
    .unwrap();
    assert!(
        verify(&wrong, &authorization)
            .unwrap_err()
            .to_string()
            .contains("complete Account/device")
    );
    let mut wrong = bodies[0].clone();
    wrong.source_commit_ref = Some(arkret_sdk::KeyBackupSourceCommitRef {
        stream_commit_id: arkret_sdk::StreamCommitId::from_digest([7; 32]),
        device_generation_ref: 2,
    });
    assert!(
        verify(&wrong, &authorization)
            .unwrap_err()
            .to_string()
            .contains("historical generation")
    );
}

#[test]
fn upload_chain_uses_complete_signed_envelopes_and_canonical_supersedes_digest() {
    let (bodies, list) = sealed_chain();
    let ordered =
        super::ordered_active_summaries(&list, arkret_sdk::BackupKind::SecretStorage).unwrap();
    assert_eq!(
        super::verified_full_tail(&bodies, &ordered).unwrap(),
        &bodies[1]
    );
    let mut changed = bodies.clone();
    changed[1].supersedes_digest =
        Some(arkret_sdk::Hash::new(format!("sha256:{}", "00".repeat(32))).unwrap());
    let mut changed_list = list.clone();
    changed_list.backups[1] = summary(&changed[1]);
    let ordered =
        super::ordered_active_summaries(&changed_list, arkret_sdk::BackupKind::SecretStorage)
            .unwrap();
    assert!(
        super::verified_full_tail(&changed, &ordered).is_err(),
        "canonical predecessor digest mismatch must reject"
    );
    assert!(
        super::verified_full_tail(&bodies, &ordered)
            .unwrap_err()
            .to_string()
            .contains("exact listed summary")
    );
}

#[test]
fn upload_chain_rejects_fork_gap_huge_sequence_and_wrong_complete_actor() {
    let (_, list) = sealed_chain();
    for sequence in [0, 2, u64::MAX] {
        let mut bad = list.clone();
        bad.backups[1].series_sequence = sequence;
        assert!(
            super::ordered_active_summaries(&bad, arkret_sdk::BackupKind::SecretStorage)
                .unwrap_err()
                .to_string()
                .contains("duplicate sequence, gap or fork")
        );
    }
    let mut bad = list.clone();
    bad.backups[1].supersedes_id =
        Some(arkret_sdk::BackupId::new("ak:backup:01964137-0000-7000-8000-00000000ffff").unwrap());
    assert!(
        super::ordered_active_summaries(&bad, arkret_sdk::BackupKind::SecretStorage)
            .unwrap_err()
            .to_string()
            .contains("broken link")
    );
    let mut bad = list.clone();
    let mut account = bad.active_series.account_id.clone();
    account.station_id = arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
    bad.backups[1].actor_id = arkret_sdk::ActorId::account(account);
    assert!(
        super::ordered_active_summaries(&bad, arkret_sdk::BackupKind::SecretStorage)
            .unwrap_err()
            .to_string()
            .contains("complete Account")
    );
    let mut absent = list;
    absent.active_series.secret_storage = arkret_sdk::BackupActiveSeriesPointer::Absent {};
    assert!(
        super::ordered_active_summaries(&absent, arkret_sdk::BackupKind::SecretStorage)
            .unwrap()
            .is_empty(),
        "orphan inventory must not infer an active tail"
    );
}

#[test]
fn source_checkpoint_has_one_closed_wire_shape() {
    let source =
        super::key_backup_source_commit_ref(arkret_sdk::StreamCommitId::from_digest([7; 32]), 4)
            .unwrap();
    let wire = serde_json::json!({"source_commit_ref": source});
    assert!(wire.get("source_ref").is_none());
    assert_eq!(wire["source_commit_ref"]["device_generation"], 4);
    assert!(
        wire["source_commit_ref"]
            .get("committed_event_ref")
            .is_none()
    );

    assert!(
        serde_json::from_value::<arkret_sdk::KeyBackupSourceCommitRef>(serde_json::json!({
            "stream_commit_id": arkret_sdk::StreamCommitId::from_digest([7; 32]),
            "device_generation": "4"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<arkret_sdk::KeyBackupSourceCommitRef>(serde_json::json!({
            "committed_event_ref": {
                "event_id": "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD"
            },
            "device_generation": 4
        }))
        .is_err()
    );
    assert!(
        super::key_backup_source_commit_ref(arkret_sdk::StreamCommitId::from_digest([7; 32]), 0)
            .is_err()
    );
}

fn policy_summary(
    public_key: &[u8; 32],
    signing_revoked: bool,
    suite: arkret_sdk::RecoveryBackupHpkeSuite,
) -> (arkret_sdk::RecoveryPolicySummary, arkret_sdk::AccountId) {
    let account_id = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkholder").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let policy_id =
        arkret_sdk::PolicyId::new("ak:policy:019b1000-0000-7000-8000-000000000001").unwrap();
    let trust_domain = arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap();
    let not_before = arkret_canonical::Timestamp::from_parts(1_700_000_000, 0).unwrap();
    let expires_at = arkret_canonical::Timestamp::from_parts(2_000_000_000, 0).unwrap();
    let methods = vec![arkret_sdk::RecoveryMethod::RecoveryUnlock {
        keys: vec![arkret_sdk::RecoveryKeyEntry {
            verification_method: arkret_sdk::DidUrl::new("did:webvh:z6mkholder#recovery-proof-1")
                .unwrap(),
            public_key_multibase: "z6MkgYhM6gL4zCv3DEv4bL3TqgH4A5yMSXPKfHKqzrMzqJK8".to_owned(),
            signature_algorithm: arkret_sdk::RecoverySignatureAlgorithm::Ed25519,
            not_before,
            expires_at,
            revoked_at: signing_revoked.then_some(not_before),
            backup_hpke: arkret_sdk::RecoveryKeyAgreementEntry {
                key_agreement_ref: arkret_sdk::DidUrl::new("did:webvh:z6mkholder#backup-hpke-1")
                    .unwrap(),
                key_agreement_algorithm: arkret_sdk::RecoveryKeyAgreementAlgorithm::X25519,
                public_key_multibase: arkret_crypto::identity_root::x25519_public_multikey(
                    public_key,
                ),
                hpke_suites: vec![suite],
                r#use: arkret_sdk::RecoveryKeyAgreementUse::BackupHpke,
                not_before,
                expires_at,
                revoked_at: None,
            },
        }],
    }];
    let policy = arkret_sdk::RecoveryPolicy {
        schema: arkret_sdk::SchemaId::RECOVERY_POLICY_V1.to_owned(),
        policy_id: policy_id.clone(),
        account_id: account_id.clone(),
        policy_revision: 1,
        supersedes_id: None,
        trust_domain: trust_domain.clone(),
        cooldown_ms: None,
        issued_at: not_before,
        not_before: Some(not_before),
        expires_at: Some(expires_at),
        signature_proof: arkret_sdk::RecoveryPolicySignatureProof {
            verification_method: arkret_sdk::DidUrl::new("did:webvh:z6mkholder#recovery-proof-1")
                .unwrap(),
            signature_algorithm: arkret_sdk::RecoverySignatureAlgorithm::Ed25519,
            signature: arkret_sdk::Base64UrlString::new("AA".to_owned()).unwrap(),
        },
        methods: methods.clone(),
        extra: Default::default(),
    };
    (
        arkret_sdk::RecoveryPolicySummary {
            policy_id,
            account_id: account_id.clone(),
            policy_revision: 1,
            acceptance_basis_ref: arkret_sdk::StreamCommitId::from_digest([3; 32]),
            recovery_policy_ref: None,
            trust_domain,
            supersedes_id: None,
            issued_at: not_before,
            expires_at: Some(expires_at),
            accepted_at: Some(not_before),
            policy: Some(policy),
            methods,
        },
        account_id,
    )
}

#[test]
fn recovery_backup_recipient_uses_the_inline_policy_entry() {
    let public_key = [7; 32];
    let (policy, account_id) = policy_summary(
        &public_key,
        false,
        arkret_sdk::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1,
    );

    let (key_ref, policy_id, version) = active_recovery_backup_recipient(
        &policy,
        &account_id,
        account_id.principal_id.as_str(),
        &public_key,
    )
    .unwrap();

    assert_eq!(key_ref, "did:webvh:z6mkholder#backup-hpke-1");
    assert_eq!(policy_id, "ak:policy:019b1000-0000-7000-8000-000000000001");
    assert_eq!(version, 1);
}

#[test]
fn recovery_backup_recipient_rejects_revoked_proof_key_or_wrong_suite() {
    let public_key = [7; 32];
    let cases = [
        (
            true,
            arkret_sdk::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1,
        ),
        (
            false,
            arkret_sdk::RecoveryBackupHpkeSuite::X25519AeadAes256GcmV1,
        ),
    ];

    for (signing_revoked, suite) in cases {
        let (policy, account_id) = policy_summary(&public_key, signing_revoked, suite);
        let error = active_recovery_backup_recipient(
            &policy,
            &account_id,
            account_id.principal_id.as_str(),
            &public_key,
        )
        .unwrap_err();
        assert!(error.to_string().contains("uniquely match"));
    }
}

#[test]
fn upload_backup_ids_are_formal_typed_ids() {
    let backup_id = super::fresh_backup_id().unwrap();
    let reparsed = arkret_sdk::BackupId::new(backup_id.to_string()).unwrap();
    assert_eq!(reparsed, backup_id);

    let foreign_namespace = backup_id.as_str().replacen("ak:backup:", "ak:event:", 1);
    assert!(arkret_sdk::BackupId::new(foreign_namespace).is_err());
}

#[tokio::test]
async fn own_accepted_predecessors_avoid_unlock_but_never_replace_chain_checks() {
    use crate::secure_key_store::{MemorySecureKeyStore, UserLocalStore};

    let store = MemorySecureKeyStore::default();
    let (chain, list) = sealed_chain();
    let account = &list.active_series.account_id;
    let device = chain[0].signature_proof.device_id.as_ref().unwrap();
    let scope = UserLocalStore::new(account.clone(), device.clone()).unwrap();
    let other = UserLocalStore::new(
        account.clone(),
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000002").unwrap(),
    )
    .unwrap();
    let unlock = || async { anyhow::bail!("429 backup unlock rate limit") };
    let mut loaded = Vec::new();
    for (body, summary) in chain.iter().zip(&list.backups) {
        let mut ack = arkret_sdk::KeysBackupsReplaceResponseBody {
            status: arkret_sdk::KeyBackupPutStatus::Accepted,
            backup_id: body.backup_id.clone(),
            ciphertext_digest: body.ciphertext_digest.clone(),
        };
        let mut wrong = ack.clone();
        wrong.backup_id = chain
            .iter()
            .find(|b| b.backup_id != body.backup_id)
            .unwrap()
            .backup_id
            .clone();
        assert!(
            super::remember_uploaded_link(&store, account, device.as_str(), body, &wrong)
                .await
                .is_err()
        );
        wrong.backup_id = ack.backup_id.clone();
        wrong.ciphertext_digest =
            arkret_sdk::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        assert!(
            super::remember_uploaded_link(&store, account, device.as_str(), body, &wrong)
                .await
                .is_err()
        );
        assert!(
            super::remember_uploaded_link(&store, account, other.device_id().as_str(), body, &ack)
                .await
                .is_err()
        );
        assert_eq!(
            super::predecessor_bytes(&store, &scope, summary, unlock())
                .await
                .unwrap_err()
                .to_string(),
            "429 backup unlock rate limit"
        );
        for status in [
            arkret_sdk::KeyBackupPutStatus::Accepted,
            arkret_sdk::KeyBackupPutStatus::Duplicate,
        ] {
            ack.status = status;
            super::remember_uploaded_link(&store, account, device.as_str(), body, &ack)
                .await
                .unwrap();
        }
        assert_eq!(
            super::predecessor_bytes(&store, &other, summary, unlock())
                .await
                .unwrap_err()
                .to_string(),
            "429 backup unlock rate limit"
        );
        let mut changed = summary.clone();
        changed.series_sequence += 1;
        assert!(
            super::predecessor_bytes(&store, &scope, &changed, async {
                panic!("mismatch must fail closed")
            })
            .await
            .is_err()
        );
        let mut redacted = summary.clone();
        redacted.contents.clear();
        let value = super::predecessor_bytes(&store, &scope, &redacted, unlock())
            .await
            .unwrap();
        assert_eq!(value, serde_json::to_value(body).unwrap());
        loaded.push(serde_json::from_value(value).unwrap());
    }
    let summaries: Vec<_> = list.backups.iter().collect();
    super::verified_full_tail(&loaded, &summaries).unwrap();
    loaded[1].supersedes_digest =
        Some(arkret_sdk::Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap());
    let forged = summary(&loaded[1]);
    assert!(super::verified_full_tail(&loaded, &[summaries[0], &forged]).is_err());
}
