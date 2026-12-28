use ed25519_dalek::Verifier as _;

use super::*;

fn committed_ref(
    event_id: &str,
    commit_seed: u8,
    realm_id: &arkret_sdk::RealmId,
    stream_position: u64,
) -> arkret_wire::CommittedEventRef {
    arkret_wire::CommittedEventRef {
        event_id: arkret_sdk::EventId::new(event_id).unwrap(),
        commit_id: arkret_sdk::StreamCommitId::from_digest([commit_seed; 32]),
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        stream_position,
    }
}

fn recovery_unlock_fixture() -> (
    String,
    arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    RecoveryPolicySummary,
    arkret_sdk::RecoverySession,
) {
    let (words, key, policy, session, _) = verified_recovery_fixture();
    (words, key, policy, session)
}

pub(crate) fn verified_recovery_fixture() -> (
    String,
    arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    RecoveryPolicySummary,
    arkret_sdk::RecoverySession,
    arkret_sdk::Did,
) {
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    crate::operation::set_authoring_station_id(None);
    let holder = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: &arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        endpoint: &url::Url::parse("https://principal.example/").unwrap(),
        root_seed: [11; 32],
        next_root_seed: [12; 32],
        device_seed: [9; 32],
        device_hpke_private_key: [13; 32],
        device_id: "ak:device:01964137-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        genesis_salt: arkret_wire::GenesisSalt::new(arkret_sdk::canonical::base64url_encode(
            [61; 32],
        ))
        .unwrap(),
        created_at: crate::clock::now_utc_canonical() - jiff::SignedDuration::from_mins(1),
    })
    .unwrap();
    let principal_did = holder.resolution.did;
    let account_id = holder.account;
    let mut prefix = holder.endpoint_auth_bundle.bundle;
    let words = crate::recovery_crypto::format_recovery_key(&[7_u8; 32]);
    let key_material =
        arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(&words, "", 0)
            .unwrap();
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [9_u8; 32],
        principal_did.as_str(),
        format!("{principal_did}#founding-device"),
    );
    let policy: RecoveryPolicy = serde_json::from_value(
        build_signed_genesis_recovery_policy_with_signer(
            &principal_did,
            &account_id,
            "ak:trust_domain:test",
            &key_material,
            &signer,
        )
        .unwrap(),
    )
    .unwrap();
    let recovery_method = policy
        .methods
        .iter()
        .find_map(|method| match method {
            arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => {
                Some(keys[0].verification_method.clone())
            }
            _ => None,
        })
        .unwrap();
    let summary = RecoveryPolicySummary {
        policy_id: policy.policy_id.clone(),
        account_id: account_id.clone(),
        policy_revision: policy.policy_revision,
        acceptance_basis_ref: arkret_sdk::StreamCommitId::from_digest([6; 32]),
        recovery_policy_ref: Some(arkret_sdk::RecoveryPolicyRef {
            policy_id: policy.policy_id.clone(),
            policy_revision: policy.policy_revision,
        }),
        trust_domain: policy.trust_domain.clone(),
        supersedes_id: policy.supersedes_id.clone(),
        issued_at: policy.issued_at,
        expires_at: policy.expires_at,
        accepted_at: Some(policy.issued_at),
        methods: policy.methods.clone(),
        policy: policy.clone(),
    };
    let realm_id = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [7; 32],
    ));
    let commit_id = arkret_sdk::StreamCommitId::from_digest([8; 32]);
    let device_signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let device_multikey = arkret_sdk::canonical::ed25519_pubkey_to_did_key_multibase(
        device_signing_key.verifying_key().as_bytes(),
    );
    let created_at = policy.issued_at;
    let certificate = &mut prefix.generation_entries[0].certificate;
    certificate.issued_at = created_at;
    certificate.initial_recovery_policy = endpoint_policy_core(&policy).unwrap();
    use arkret_signatures::endpoint_auth::{
        generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
    };
    sign_generation_anchor_pop(certificate, &[9; 32]).unwrap();
    certificate.authority_proof.signatures = vec![
        sign_endpoint_input(
            &generation_certificate_input(certificate).unwrap(),
            &[11; 32],
        )
        .unwrap(),
    ];
    // Use the frozen issuance time so signing across a second boundary
    // cannot extend the session. Keep a whole-second expiry to exercise
    // the wire's required .000 millisecond precision.
    let deadline = created_at
        + jiff::SignedDuration::from_secs(arkret_sdk::RECOVERY_SESSION_DEFAULT_TTL_SECONDS);
    let expires_at = arkret_canonical::Timestamp::from_parts(deadline.as_second(), 0).unwrap();
    let session: arkret_sdk::RecoverySession = serde_json::from_value(serde_json::json!({
        "schema": "ak.schema.recovery_session.v1",
        "request_id": "ak:request:0198ff00-0000-7000-8000-00000000000b",
        "recovery_session_id": "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c",
        "session_grant_ref": {"issuer_id": account_id.station_id,"id":"ak:session_grant:0198ff00-0000-7000-8000-000000000009"},
        "session_grant_cnf_jkt": arkret_sdk::canonical::base64url_encode([5; 32]),
        "account_id": account_id,
        "requesting_device_id": "ak:device:0198ff00-0000-7000-8000-00000000000a",
        "requesting_device_public_key_did": format!("did:key:{device_multikey}"),
        "trust_domain": policy.trust_domain,
        "policy_id": policy.policy_id,
        "policy_revision": policy.policy_revision,
        "identity_model": "pcr_policy",
        "current_device_generation": 1,
        "current_endpoint_auth_bundle": prefix,
        "realm_stream_head": {
            "stream_ref": {"kind": "realm", "realm_id": realm_id},
            "stream_position": 12,
            "commit_id": commit_id,
        },
        "publication_authority_context": {
            "authority_commit_id": commit_id,
            "scope_ref": {"kind": "realm", "realm_id": realm_id},
            "authority_set_policy": {
                "schema": "ak.schema.authority_set_policy.v1",
                "authority_set": "ak.authority_set.recovery.identity_reanchor.v1",
                "policy_kind": "principal_control",
                "scope_ref": {"kind": "realm", "realm_id": realm_id},
                "source_commit_id": commit_id,
                "authorization_rules": [{
                    "rule_key": "recovery_unlock",
                    "issuer_role": "identity_recovery",
                    "allowed_actions": ["ak.device.reanchor"],
                    "issuers": [{"verification_method": recovery_method}],
                    "min_signature_count": 1,
                }],
            },
            "allowed_actions": ["ak.device.reanchor"],
        },
        "publication_authority_context_digest": format!("sha256:{}", "ab".repeat(32)),
        "challenge": arkret_sdk::canonical::base64url_encode([2; 32]),
        "state": "pending",
        "expires_at": expires_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "created_at": created_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "updated_at": created_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
    }))
    .unwrap();
    session.validate_shape().unwrap();
    (words, key_material, summary, session, principal_did)
}

#[test]
fn recovery_unlock_proof_uses_frozen_policy_method_and_single_signature() {
    let (words, key_material, policy, session) = recovery_unlock_fixture();
    let proof = build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap();
    let arkret_sdk::RecoverySessionProof::RecoveryUnlock(proof) = proof else {
        panic!("expected recovery_unlock proof");
    };
    let policy_method = policy
        .policy
        .methods
        .iter()
        .find_map(|method| match method {
            arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => {
                Some(keys[0].verification_method.clone())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(proof.verification_method, policy_method);
    let proof_value = serde_json::to_value(&proof).unwrap();
    assert!(
        !proof_value
            .as_object()
            .unwrap()
            .contains_key("recovery_secret_ref")
    );
    assert!(
        !proof_value
            .as_object()
            .unwrap()
            .contains_key("unlock_commitment")
    );

    let transcript = recovery_unlock_transcript(&session, proof.verification_method).unwrap();
    let bytes = arkret_sdk::canonical::canonical_json_bytes(&transcript).unwrap();
    let signature = arkret_sdk::canonical::base64url_decode(proof.signature.as_str()).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&key_material.recovery_proof_public_key)
        .unwrap()
        .verify(&bytes, &signature)
        .unwrap();
}

#[test]
fn verified_replay_reproduces_the_original_signed_request_only() {
    let (words, _, policy, mut session) = recovery_unlock_fixture();
    let proof = build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap();
    let arkret_sdk::RecoverySessionProof::RecoveryUnlock(unlock) = &proof else {
        panic!("expected recovery_unlock proof");
    };
    let transcript =
        recovery_unlock_transcript(&session, unlock.verification_method.clone()).unwrap();
    session.state = arkret_sdk::RecoverySessionState::Verified;
    session.proof_summary = Some(arkret_models_crypto::RecoverySessionProofSummary {
        kind: RecoveryProofKind::RecoveryUnlock,
        proof_digest: arkret_wire::Hash::new(
            arkret_sdk::canonical::canonical_sha256(&transcript).unwrap(),
        )
        .unwrap(),
    });
    assert_eq!(
        build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap(),
        proof
    );
    session.proof_summary.as_mut().unwrap().kind = RecoveryProofKind::DidRoot;
    assert!(build_recovery_unlock_proof_from_words(&session, &policy, &words).is_err());
}

#[test]
fn recovery_unlock_proof_rejects_non_frozen_policy_and_wrong_words() {
    let (words, _key_material, mut policy, session) = recovery_unlock_fixture();
    policy.policy_revision += 1;
    assert!(
        build_recovery_unlock_proof_from_words(&session, &policy, &words)
            .unwrap_err()
            .to_string()
            .contains("frozen accepted policy/version")
    );

    let (_words, _key_material, policy, session) = recovery_unlock_fixture();
    let wrong_words = crate::recovery_crypto::format_recovery_key(&[8_u8; 32]);
    assert!(
        build_recovery_unlock_proof_from_words(&session, &policy, &wrong_words)
            .unwrap_err()
            .to_string()
            .contains("does not match one active recovery proof")
    );
}

#[test]
fn pcr_genesis_coordinates_require_exact_ordered_realm_positions() {
    let realm_id =
        arkret_sdk::RealmId::new("ak:realm:AV0aa7N4-6SpEMTq2vRgjNbMjn0vCIqfM5PxnJ-qQpPP").unwrap();
    let create_id =
        arkret_sdk::EventId::new("ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    let authorize_id =
        arkret_sdk::EventId::new("ak:event:ASgi2U7PbVyNs4UpiQAoXKoHv84g07gpBvuddCGiMMG1").unwrap();
    let commits = [
        committed_ref(create_id.as_str(), 1, &realm_id, 0),
        committed_ref(authorize_id.as_str(), 2, &realm_id, 1),
        committed_ref(
            "ak:event:AXNgY3Sr96gsKv4_I4xfFf7FBcqarvyU7Z0p7VHhWnwS",
            3,
            &realm_id,
            2,
        ),
    ];

    validate_pcr_genesis_coordinates(&realm_id, &create_id, &authorize_id, &commits).unwrap();

    let mut wrong_position = commits.clone();
    wrong_position[1].stream_position = 2;
    assert!(
        validate_pcr_genesis_coordinates(&realm_id, &create_id, &authorize_id, &wrong_position,)
            .is_err()
    );

    let mut swapped = commits;
    swapped.swap(0, 1);
    assert!(
        validate_pcr_genesis_coordinates(&realm_id, &create_id, &authorize_id, &swapped).is_err()
    );
}

#[test]
fn genesis_policy_uses_explicit_account_station_and_only_recovery_key_method() {
    crate::operation::set_authoring_station_id(None);
    let principal_did =
        arkret_sdk::Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
    let account_id = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&principal_did).unwrap(),
        arkret_sdk::DidCoreId::new(
            "ak:did_core:webvh:z6mkfixture:onboarding-station.example".to_owned(),
        )
        .unwrap(),
    );
    let key_material = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        &crate::recovery_crypto::format_recovery_key(&[7_u8; 32]),
        "",
        0,
    )
    .unwrap();
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [9_u8; 32],
        principal_did.as_str(),
        format!("{principal_did}#founding-device"),
    );

    let value = build_signed_genesis_recovery_policy_with_signer(
        &principal_did,
        &account_id,
        "ak:trust_domain:test",
        &key_material,
        &signer,
    )
    .unwrap();
    let policy: RecoveryPolicy = serde_json::from_value(value).unwrap();

    assert_eq!(policy.account_id, account_id);
    assert_eq!(policy.methods.len(), 1);
    assert!(matches!(
        policy.methods.first(),
        Some(arkret_sdk::RecoveryMethod::RecoveryUnlock { .. })
    ));
}
