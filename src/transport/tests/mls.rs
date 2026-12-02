use chrono::{TimeZone as _, Utc};
use serde_json::json;

use crate::mls_api_helpers;

#[test]
fn keypackage_upload_endpoint_signature_is_raw_signature_tuple() {
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [43u8; 32],
        "did:web:alice.example",
        "did:web:alice.example#device",
    );
    let timestamp = Utc.timestamp_opt(1_774_310_400, 0).single().unwrap();
    let principal_id = crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap();
    let unsigned = arkret_sdk::KeyPackagesUploadFields {
        actor_id: arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            principal_id.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
        )),
        principal_id,
        device_id: Some(
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001".to_owned())
                .unwrap(),
        ),
        agent_verification_method: None,
        agent_key_authorize_event_id: None,
        keypackages: vec![arkret_sdk::KeyPackageUploadEntry {
            keypackage_id: "ak:mls:kp:0196419b-0000-7000-8000-000000000001".to_owned(),
            keypackage_ref:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            keypackage: arkret_sdk::Base64UrlString::new("AA").unwrap(),
            cipher_suites: vec!["MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned()],
            capabilities: vec!["ak.content.v1".to_owned()],
            expires_at: timestamp + chrono::Duration::days(7),
            created_at: timestamp,
            last_resort: None,
        }],
        expires_at: None,
        strand_id: None,
        mls_group_id: None,
    };
    let signature = mls_api_helpers::sign_keypackage_upload_batch_with_signer(&signer, &unsigned)
        .expect("KeyPackage upload signature builds");

    assert_eq!(signature.signature_algorithm.as_deref(), Some("Ed25519"));
    assert_eq!(signature.kid.as_str(), "did:web:alice.example#device");
    let signature = signature.signature.as_str();
    assert_eq!(signature.len(), 86);
    assert!(!signature.contains('='));
}

#[test]
fn keypackage_claim_request_carries_required_capabilities() {
    let signer = std::sync::Arc::new(
        crate::event_signer::build_ed25519_signer_with_verification_method(
            [44u8; 32],
            "did:web:bob.example",
            "did:web:bob.example#device",
        ),
    );
    let _guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer));
    let requester_device_id = "ak:device:0196419b-0000-7000-8000-000000000002";
    let requester_device_authorize_event_id =
        arkret_sdk::EventId::new("ak:event:AR4gvLBB1qlq1zRAQHvDYQrKit2SLLNUPBG8C1idlQAc").unwrap();
    let realm_id =
        arkret_sdk::RealmId::new("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk").unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let group_id = scope.canonical_mls_group_id().unwrap();
    let body = mls_api_helpers::build_mls_keypackage_claim_request(
        "did:web:alice.example",
        &scope,
        "ak:did_core:web:bob.example",
        requester_device_id,
        &requester_device_authorize_event_id,
        "ak:did_core:web:source.example",
        "ak:did_core:web:destination.example",
        "AAAAAAAAAAAAAAAAAAAAAA",
        Some("ak:device:0196419b-0000-7000-8000-000000000001"),
        group_id.as_str(),
        None,
        Some(&arkret_sdk::RealmCommitId::from_digest([7; 32])),
        None,
    )
    .expect("claim request builds");

    let expected = mls_api_helpers::mls_keypackage_claim_required_capabilities().unwrap();
    assert_eq!(
        body.target_membership_commit_id,
        Some(arkret_sdk::RealmCommitId::from_digest([7; 32]))
    );
    assert_eq!(body.effective_scope, scope);
    assert_eq!(body.unsigned_request().effective_scope, scope);
    assert_eq!(body.required_capabilities, expected);
    assert_eq!(
        body.requester_account_id
            .as_ref()
            .expect("device requester has an exact account")
            .principal_id
            .as_str(),
        "ak:did_core:web:bob.example"
    );
    assert_eq!(
        body.service_binding.destination_id.as_str(),
        "ak:did_core:web:destination.example"
    );
    match &body.requester_authorization {
        arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id: actual_device_id,
            device_authorize_event_id,
            ..
        } => {
            assert_eq!(actual_device_id.as_str(), requester_device_id);
            assert_eq!(
                device_authorize_event_id,
                &requester_device_authorize_event_id
            );
        }
        arkret_sdk::PeerKeyPackageRequesterAuthorization::Agent { .. }
        | arkret_sdk::PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
            panic!("human caller must author device authorization")
        }
    }

    let wire = serde_json::to_value(&body).expect("claim request serializes");
    assert_eq!(
        wire["required_capabilities"],
        json!(arkret_sdk::ARKRET_MLS_KEY_PACKAGE_CAPABILITIES)
    );
    assert_eq!(wire["claim_request_id"], json!("AAAAAAAAAAAAAAAAAAAAAA"));
    assert!(wire.get("claim_nonce").is_none());

    let endpoint = arkret_sdk::MlsEndpointIdentity::agent_runtime(
        arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        arkret_sdk::DidUrl::new("did:web:agent.example#runtime").unwrap(),
        requester_device_authorize_event_id.clone(),
    )
    .unwrap();
    let agent_body = mls_api_helpers::build_mls_keypackage_claim_request(
        "ak:did_core:web:agent.example",
        &scope,
        "ak:did_core:web:bob.example",
        requester_device_id,
        &requester_device_authorize_event_id,
        "ak:did_core:web:source.example",
        "ak:did_core:web:destination.example",
        "AAAAAAAAAAAAAAAAAAAAAA",
        None,
        group_id.as_str(),
        Some(&endpoint),
        None,
        None,
    )
    .unwrap();
    assert!(agent_body.target_account_id.is_none());
    assert!(agent_body.target_device_ids.is_empty());
    assert_eq!(
        agent_body.target_agent_id.as_ref().unwrap().as_str(),
        "ak:did_core:web:agent.example"
    );
    assert_eq!(
        agent_body
            .target_agent_verification_method
            .as_ref()
            .unwrap()
            .as_str(),
        "did:web:agent.example#runtime"
    );
    assert_eq!(
        agent_body.target_agent_key_authorize_event_id.as_ref(),
        Some(&requester_device_authorize_event_id)
    );
}

#[test]
fn keypackage_claim_request_rejects_cross_principal_signer() {
    let signer = std::sync::Arc::new(
        crate::event_signer::build_ed25519_signer_with_verification_method(
            [45u8; 32],
            "did:web:bob.example",
            "did:web:bob.example#device",
        ),
    );
    let _guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer));
    let requester_device_authorize_event_id =
        arkret_sdk::EventId::new("ak:event:AR4gvLBB1qlq1zRAQHvDYQrKit2SLLNUPBG8C1idlQAc").unwrap();

    let error = mls_api_helpers::build_mls_keypackage_claim_request(
        "ak:did_core:web:alice.example",
        &arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(
                "ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk",
            )
            .unwrap(),
        },
        "ak:did_core:web:mallory.example",
        "ak:device:0196419b-0000-7000-8000-000000000002",
        &requester_device_authorize_event_id,
        "ak:did_core:web:source.example",
        "ak:did_core:web:destination.example",
        "AAAAAAAAAAAAAAAAAAAAAA",
        Some("ak:device:0196419b-0000-7000-8000-000000000001"),
        "mls-group-1",
        None,
        None,
        None,
    )
    .expect_err("a signer for another principal must be rejected");

    assert!(
        error
            .to_string()
            .contains("does not project to the KeyPackage claim requester"),
        "unexpected error: {error}"
    );
}

#[test]
fn keypackage_claim_preserves_subscope_and_rejects_mismatched_group() {
    use base64::Engine as _;
    use ed25519_dalek::Verifier as _;

    let seed = [46u8; 32];
    let signer = std::sync::Arc::new(
        crate::event_signer::build_ed25519_signer_with_verification_method(
            seed,
            "did:web:bob.example",
            "did:web:bob.example#device",
        ),
    );
    let _guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer));
    let authorize =
        arkret_sdk::EventId::new("ak:event:AR4gvLBB1qlq1zRAQHvDYQrKit2SLLNUPBG8C1idlQAc").unwrap();
    let realm_id =
        arkret_sdk::RealmId::new("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk").unwrap();
    let realm_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let scopes = [
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&authorize),
        },
        arkret_sdk::ScopeRef::Sidecar {
            realm_id,
            sidecar_id: arkret_sdk::SidecarId::from_event_id(&authorize),
        },
    ];
    let build = |scope: &arkret_sdk::ScopeRef, group: &str| {
        mls_api_helpers::build_mls_keypackage_claim_request(
            "ak:did_core:web:alice.example",
            scope,
            "ak:did_core:web:bob.example",
            "ak:device:0196419b-0000-7000-8000-000000000002",
            &authorize,
            "ak:did_core:web:source.example",
            "ak:did_core:web:destination.example",
            "AAAAAAAAAAAAAAAAAAAAAA",
            Some("ak:device:0196419b-0000-7000-8000-000000000001"),
            group,
            None,
            None,
            None,
        )
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let realm_group = realm_scope.canonical_mls_group_id().unwrap();
    for scope in scopes {
        let group = scope.canonical_mls_group_id().unwrap();
        let body = build(&scope, group.as_str()).unwrap();
        assert_eq!(body.effective_scope, scope);
        assert_eq!(body.unsigned_request().effective_scope, scope);
        let unsigned = body.unsigned_request();
        let input = arkret_sdk::keypackage_claim_authorization_signing_bytes(
            &unsigned,
            &body.service_binding,
            &body.requester_authorization,
        )
        .unwrap();
        let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
            &body.requester_authorization
        else {
            unreachable!()
        };
        let proof = ed25519_dalek::Signature::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(signature.signature.as_str())
                .unwrap(),
        )
        .unwrap();
        key.verify(&input, &proof).unwrap();
        let mut redirected = unsigned;
        redirected.intended_realm_id = realm_scope.realm_id().clone();
        redirected.effective_scope = realm_scope.clone();
        redirected.mls_group_id = realm_group.clone();
        let altered = arkret_sdk::keypackage_claim_authorization_signing_bytes(
            &redirected,
            &body.service_binding,
            &body.requester_authorization,
        )
        .unwrap();
        assert!(key.verify(&altered, &proof).is_err());
        assert!(build(&scope, realm_group.as_str()).is_err());
    }
    assert!(build(&arkret_sdk::ScopeRef::RealmGenesis, realm_group.as_str()).is_err());
}

#[test]
fn ordinary_claim_signs_and_carries_the_complete_private_authority() {
    use crate::mls::private_admission::ClaimAuthority;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    for original in [
        &fixture["post_join_allocation"]["claim"],
        &fixture["existing_member_leaf_allocation"]["first_claim"],
    ] {
        let model: arkret_sdk::KeyPackagesClaimRequestBody =
            serde_json::from_value(original.clone()).unwrap();
        let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            ..
        } = &model.requester_authorization
        else {
            panic!("expected fixture device")
        };
        let did = arkret_sdk::verification_method_did(verification_method.as_str()).unwrap();
        let signer = std::sync::Arc::new(
            crate::event_signer::build_ed25519_signer_with_verification_method(
                [37; 32],
                did.to_string(),
                verification_method.to_string(),
            ),
        );
        let _guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer));
        let authority = match (&model.mls_join_admission_receipt, &model.leaf_allocation) {
            (Some(r), None) => ClaimAuthority::Join(r.clone()),
            (None, Some(g)) => ClaimAuthority::Leaf(g.clone()),
            _ => panic!("fixture needs one authority"),
        };
        let request = mls_api_helpers::build_mls_keypackage_claim_request(
            model
                .target_account_id
                .as_ref()
                .unwrap()
                .principal_id
                .as_str(),
            &model.effective_scope,
            model
                .requester_account_id
                .as_ref()
                .unwrap()
                .principal_id
                .as_str(),
            requester_device_id.as_str(),
            device_authorize_event_id,
            model.service_binding.source_id.as_str(),
            model.service_binding.destination_id.as_str(),
            model.claim_request_id.as_str(),
            Some(model.target_device_ids[0].as_str()),
            model.mls_group_id.as_str(),
            None,
            model.target_membership_commit_id.as_ref(),
            Some(&authority),
        )
        .unwrap();
        assert_eq!(
            request.mls_join_admission_receipt,
            model.mls_join_admission_receipt
        );
        let on_wire: arkret_sdk::KeyPackagesClaimRequestBody =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(on_wire.unsigned_request(), request.unsigned_request());
        assert_eq!(request.leaf_allocation, model.leaf_allocation);
        assert_eq!(
            request.unsigned_request().leaf_allocation_digest,
            model.leaf_allocation_digest
        );
        assert_eq!(
            request.unsigned_request().join_admission_receipt_digest,
            model.join_admission_receipt_digest
        );
        let bytes = arkret_sdk::keypackage_claim_authorization_signing_bytes(
            &request.unsigned_request(),
            &request.service_binding,
            &request.requester_authorization,
        )
        .unwrap();
        let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
            &request.requester_authorization
        else {
            panic!("expected signed device claim")
        };
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &ed25519_dalek::SigningKey::from_bytes(&[37; 32])
                .verifying_key()
                .to_bytes(),
            verification_method.as_str(),
            &bytes,
            signature,
        )
        .unwrap();
    }
}
