use serde_json::json;

use crate::mls_api_helpers;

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
        Some(&arkret_sdk::StreamCommitId::from_digest([7; 32])),
        None,
    )
    .expect("claim request builds");

    let expected = mls_api_helpers::mls_keypackage_claim_required_capabilities().unwrap();
    assert_eq!(
        body.target_membership_commit_id,
        Some(arkret_sdk::StreamCommitId::from_digest([7; 32]))
    );
    assert_eq!(body.intended_scope, scope);
    assert_eq!(body.unsigned_request().intended_scope, scope);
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
    assert_eq!(wire["claim_request_token"], json!("AAAAAAAAAAAAAAAAAAAAAA"));
    assert!(wire.get("claim_nonce").is_none());

    let endpoint = arkret_sdk::MlsEndpointIdentity::agent_runtime(
        arkret_sdk::DidCoreId::new(
            "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
        )
        .unwrap(),
        arkret_sdk::DidUrl::new("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime")
            .unwrap(),
        requester_device_authorize_event_id.clone(),
    )
    .unwrap();
    let agent_body = mls_api_helpers::build_mls_keypackage_claim_request(
        "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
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
        agent_body
            .target_agent_account_id
            .as_ref()
            .unwrap()
            .principal_id
            .as_str(),
        "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG"
    );
    assert_eq!(
        agent_body
            .target_agent_verification_method
            .as_ref()
            .unwrap()
            .as_str(),
        "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime"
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
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&authorize),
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
        assert_eq!(body.intended_scope, scope);
        assert_eq!(body.unsigned_request().intended_scope, scope);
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
        redirected.intended_scope = realm_scope.clone();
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
        let authority = model.leaf_allocation.clone().map(ClaimAuthority::Leaf);
        let request = mls_api_helpers::build_mls_keypackage_claim_request(
            model
                .target_account_id
                .as_ref()
                .unwrap()
                .principal_id
                .as_str(),
            &model.intended_scope,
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
            model.claim_request_token.as_str(),
            Some(model.target_device_ids[0].as_str()),
            model.mls_group_id.as_str(),
            None,
            model.target_membership_commit_id.as_ref(),
            authority.as_ref(),
        )
        .unwrap();
        let on_wire: arkret_sdk::KeyPackagesClaimRequestBody =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(on_wire.unsigned_request(), request.unsigned_request());
        assert_eq!(request.leaf_allocation, model.leaf_allocation);
        assert_eq!(
            request.unsigned_request().leaf_allocation,
            model.leaf_allocation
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

#[test]
fn pending_claim_honors_retry_floor_and_both_limits() {
    use std::time::Duration;

    use arkret_sdk::http_client::RetryHint;

    use crate::transport::endpoints::pending_claim_delay;

    let mut schedule = arkret_retry::RetrySchedule::arkret_default();
    let budget = Duration::from_secs(30);
    assert_eq!(
        pending_claim_delay(&mut schedule, RetryHint::MalformedOrOverflow, budget),
        None
    );
    assert_eq!(
        pending_claim_delay(&mut schedule, RetryHint::FloorMs(5_000), budget),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        pending_claim_delay(&mut schedule, RetryHint::FloorMs(30_000), budget),
        None
    );
    assert_eq!(
        pending_claim_delay(&mut schedule, RetryHint::Absent, Duration::ZERO),
        None
    );
    for _ in 0..arkret_retry::SPEC_MAX_RETRIES {
        let _ = pending_claim_delay(&mut schedule, RetryHint::Absent, budget);
    }
    assert_eq!(
        pending_claim_delay(&mut schedule, RetryHint::Absent, budget),
        None
    );
}
