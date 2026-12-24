use super::{cached_device_authorize_event_id, seed_device_authorization_for_test};

fn self_projection_fixture(
    now: arkret_canonical::Timestamp,
    device_signing_key_did: &str,
) -> arkret_models_crypto::VerifiedDeviceProjection {
    arkret_models_crypto::VerifiedDeviceProjection {
        device_signing_key_did: arkret_sdk::DidKey::new(device_signing_key_did.to_owned()).unwrap(),
        hpke_key: arkret_sdk::NonEmptyString::new("hpke-test").unwrap(),
        device_authorize_event_id: arkret_sdk::EventId::new(
            "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
        )
        .unwrap(),
        authorized_device_generation: 7,
        device_status: arkret_models_crypto::DeviceStatus::Active,
        authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
            not_before: now,
            expires_at: None,
        },
        attested_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(30),
    }
}

const FIXTURE_SIGNER_EVIDENCE_REF: &str =
    "ak:signer_evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn self_outcome_fixture(
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    projection: &arkret_models_crypto::VerifiedDeviceProjection,
) -> arkret_models_crypto::KeysQueryResponseBody {
    serde_json::from_value(serde_json::json!({
        "device_keys": [{"account_id": account, "device_keys": {
            device.as_str(): {
                "endpoint_bundle_id":crate::test_support::committed_event::endpoint_anchor().endpoint_auth_bundle.endpoint_bundle_id, "signer_evidence_id": FIXTURE_SIGNER_EVIDENCE_REF,
                "trust_algorithms": [],
                "device_projection": projection
            }
        }}],
        "failures": [],
        "device_generations": [{"account_id": account, "generation_state": {
            "current_device_generation": 7
        }}]
    }))
    .unwrap()
}

fn projection_fixture_account() -> (arkret_sdk::AccountId, arkret_sdk::DeviceId) {
    (
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:projection-principal.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:projection-station.example").unwrap(),
        ),
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap(),
    )
}

#[test]
fn station_observation_time_is_not_a_device_authorization_lower_bound() {
    let (account, device) = projection_fixture_account();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut projection = self_projection_fixture(
        now + jiff::SignedDuration::from_secs(1),
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    );
    projection.authorization_window.not_before = now - jiff::SignedDuration::from_mins(1);
    assert!(super::projection_observation_is_fresh(&projection, now));
    for (skew, accepted) in [(30_000, true), (30_001, false)] {
        let mut shifted = projection.clone();
        shifted.attested_at = now + jiff::SignedDuration::from_millis(skew);
        shifted.expires_at = shifted.attested_at + jiff::SignedDuration::from_secs(30);
        assert_eq!(
            super::projection_observation_is_fresh(&shifted, now),
            accepted
        );
        shifted.expires_at += jiff::SignedDuration::from_millis(1);
        assert!(!super::projection_observation_is_fresh(&shifted, now));
    }
    let generation = crate::identity::authoring_generation::AuthoringGeneration {
        authority_model:
            crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
        authority_principal_id: account.principal_id.clone(),
        generation_ref: "7".to_owned(),
    };
    let outcome = self_outcome_fixture(&account, &device, &projection);
    assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_some());
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &device,
            generation.clone(),
        )
        .is_some()
    );

    assert!(!super::projection_observation_is_fresh(
        &projection,
        projection.expires_at
    ));
    projection.authorization_window.not_before = now + jiff::SignedDuration::from_mins(1);
    let not_yet_authorized = self_outcome_fixture(&account, &device, &projection);
    assert!(
        super::accepted_device_evidence(&not_yet_authorized, &account, device.as_str(),).is_none()
    );
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &not_yet_authorized,
            &account,
            &device,
            generation,
        )
        .is_none()
    );
    projection.expires_at = projection.attested_at;
    assert!(!super::projection_observation_is_fresh(&projection, now));
}

#[test]
fn local_signer_requires_exact_account_device_and_projection_key() {
    let (account, device) = projection_fixture_account();
    let signer = crate::event_signer::build_ed25519_device_signer(
        [43u8; 32],
        "did:web:projection-principal.example",
        device.as_str(),
    );
    let public_key = signer.public_key_multibase().unwrap();
    let projection = self_projection_fixture(
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        &format!("did:key:{public_key}"),
    );
    assert!(super::local_signer_matches_device_projection(
        &signer,
        &account,
        &device,
        &projection,
    ));

    let other_device =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
    assert!(!super::local_signer_matches_device_projection(
        &signer,
        &account,
        &other_device,
        &projection,
    ));

    let other_account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-principal.example").unwrap(),
        account.station_id.clone(),
    );
    assert!(!super::local_signer_matches_device_projection(
        &signer,
        &other_account,
        &device,
        &projection,
    ));

    let wrong_key_projection = self_projection_fixture(
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    );
    assert!(!super::local_signer_matches_device_projection(
        &signer,
        &account,
        &device,
        &wrong_key_projection,
    ));
}

#[tokio::test]
async fn directory_observation_is_bounded_by_the_grant_not_the_client_clock() {
    let f = crate::test_support::committed_event::endpoint_anchor();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut outcome = crate::test_support::committed_event::anchor_directory(
        now + jiff::SignedDuration::from_secs(1),
    );
    let store = garth::MemorySecureKeyStore::default();
    garth::endpoint_auth::verified_directory_device(
        &store,
        &f.account,
        &f.device_id,
        &outcome,
        now,
    )
    .await
    .unwrap();
    let projection = &mut outcome.device_keys[0]
        .device_keys
        .get_mut(&f.device_id)
        .unwrap()
        .device_projection;
    projection.authorization_window.expires_at =
        Some(projection.expires_at - jiff::SignedDuration::from_secs(1));
    assert!(
        garth::endpoint_auth::verified_directory_device(
            &garth::MemorySecureKeyStore::default(),
            &f.account,
            &f.device_id,
            &outcome,
            now
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn ambiguous_directory_generation_does_not_advance_retained_authority() {
    let fixture = crate::test_support::committed_event::endpoint_anchor();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut outcome = crate::test_support::committed_event::anchor_directory(now);
    let duplicate = outcome.device_generations[0].clone();
    outcome.device_generations.make_present().push(duplicate);
    let store = garth::MemorySecureKeyStore::default();
    assert!(
        garth::endpoint_auth::verified_directory_device(
            &store,
            &fixture.account,
            &fixture.device_id,
            &outcome,
            now
        )
        .await
        .is_err()
    );
    assert!(
        garth::endpoint_auth::retained_directory_device(
            &store,
            &fixture.account,
            &fixture.device_id,
            &fixture.unit.founding_authorize().event_id,
            now
        )
        .is_err()
    );
}

#[tokio::test]
async fn trusted_device_result_requires_exact_binding_and_current_generation() {
    // Session cache mutations share the signer/scope tests' process-wide fence.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let fixture = crate::test_support::committed_event::endpoint_anchor();
    let account = fixture.account.clone();
    let device = fixture.device_id.clone();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let (_guard, trusted) = crate::test_support::retain_anchor(now).await;
    let projection = trusted.device_projection;
    let mut outcome = crate::test_support::committed_event::anchor_directory(now);
    assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_some());
    super::reset_session_cache();
    let directory_epoch = super::cache_epoch();
    assert!(
        super::cache_accepted_device_evidence_from_outcome(
            directory_epoch,
            &outcome,
            &account,
            device.as_str(),
        )
        .is_some()
    );
    assert!(super::retained_device_authoring_key(&account.to_string(), device.as_str()).is_some());
    let generation = crate::identity::authoring_generation::AuthoringGeneration {
        authority_model:
            crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
        authority_principal_id: account.principal_id.clone(),
        generation_ref: "1".to_owned(),
    };
    let persisted = super::persisted_device_authoring_authority_from_outcome(
        &outcome,
        &account,
        &device,
        generation.clone(),
    )
    .expect("accepted projection forms durable authoring evidence");
    assert_eq!(persisted.device_projection, projection);
    super::reset_session_cache();
    let epoch = super::cache_epoch();
    assert!(super::restore_persisted_device_authoring_authority(
        epoch, &account, &device, &persisted,
    ));
    crate::identity::authoring_generation::cache_verified_principal_generation(
        &account,
        device.as_str(),
        &generation,
    );
    assert_eq!(
        crate::identity::authoring_generation::cached_principal_authoring_generation(
            &account,
            device.as_str()
        ),
        Some(generation.clone())
    );
    assert_eq!(
        super::retained_device_authoring_key(&account.to_string(), device.as_str()),
        super::public_key_from_directory_value(projection.device_signing_key_did.as_str())
    );
    // A restore is bound to the account and device it was persisted under.
    let other_account = arkret_sdk::AccountId::new(
        account.principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    );
    assert!(super::accepted_device_evidence(&outcome, &other_account, device.as_str()).is_none());
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &other_account,
            &device,
            generation.clone(),
        )
        .is_none()
    );
    assert!(!super::restore_persisted_device_authoring_authority(
        epoch,
        &other_account,
        &device,
        &persisted,
    ));
    let other_device =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &other_device,
            generation.clone(),
        )
        .is_none()
    );
    assert!(!super::restore_persisted_device_authoring_authority(
        epoch,
        &account,
        &other_device,
        &persisted,
    ));
    assert!(super::accepted_device_evidence(&outcome, &account, other_device.as_str()).is_none());
    outcome.device_generations.make_present()[0]
        .generation_state
        .current_device_generation = 8;
    assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_none());
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &device,
            generation.clone(),
        )
        .is_none()
    );
    let stale_generation = crate::identity::authoring_generation::AuthoringGeneration {
        generation_ref: "8".to_owned(),
        ..generation.clone()
    };
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &device,
            stale_generation,
        )
        .is_none()
    );
    outcome.device_generations.make_present()[0]
        .generation_state
        .current_device_generation = 1;
    // A closed authorization window fences the device even while the
    // Station's observation of the projection is still fresh.
    let closed_window = arkret_models_crypto::VerifiedDeviceProjection {
        authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
            not_before: now - jiff::SignedDuration::from_mins(10),
            expires_at: Some(now - jiff::SignedDuration::from_mins(1)),
        },
        ..projection.clone()
    };
    let mut closed = outcome.clone();
    closed.device_keys[0]
        .device_keys
        .get_mut(&device)
        .unwrap()
        .device_projection = closed_window;
    assert!(super::accepted_device_evidence(&closed, &account, device.as_str()).is_none());
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &closed,
            &account,
            &device,
            crate::identity::authoring_generation::AuthoringGeneration {
                authority_model:
                    crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
                authority_principal_id: account.principal_id.clone(),
                generation_ref: "1".to_owned(),
            },
        )
        .is_none()
    );
    outcome.device_keys[0]
        .device_keys
        .get_mut(&device)
        .unwrap()
        .device_projection
        .expires_at = now;
    assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_none());
    super::reset_session_cache();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
}

/// The persisted self authority is a Station-verified projection, not
/// portable evidence: the client never received the origin proof.
#[test]
fn persisted_self_projection_does_not_embed_portable_origin_proof() {
    let (account, device) = projection_fixture_account();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let projection = self_projection_fixture(
        now,
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    );
    let outcome = self_outcome_fixture(&account, &device, &projection);
    let persisted = super::persisted_device_authoring_authority_from_outcome(
        &outcome,
        &account,
        &device,
        crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: account.principal_id.clone(),
            generation_ref: "7".to_owned(),
        },
    )
    .expect("accepted projection forms durable authoring evidence");

    let serialized = serde_json::to_string(&persisted).unwrap();
    assert!(!serialized.contains("device_projection_attestation"));
    assert!(!serialized.contains("\"proof\""));
    assert!(!serialized.contains("\"jws\""));
}

#[test]
fn self_device_authoring_rejects_missing_endpoint_bundle_and_revoked_projection() {
    let (account, device) = projection_fixture_account();
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let projection = self_projection_fixture(
        now,
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    );
    let outcome = self_outcome_fixture(&account, &device, &projection);
    let mut missing_evidence = serde_json::to_value(&outcome).unwrap();
    missing_evidence["device_keys"][0]["device_keys"][device.as_str()]
        .as_object_mut()
        .unwrap()
        .remove("endpoint_bundle_id");
    assert!(
        serde_json::from_value::<arkret_models_crypto::KeysQueryResponseBody>(missing_evidence)
            .is_err()
    );

    let mut revoked_wire = serde_json::to_value(&outcome).unwrap();
    revoked_wire["device_keys"][0]["device_keys"][device.as_str()]["device_projection"]["device_status"] =
        serde_json::json!("revoked");
    assert!(
        serde_json::from_value::<arkret_models_crypto::KeysQueryResponseBody>(revoked_wire)
            .is_err(),
        "self keys/query cannot carry a revoked device projection"
    );
    let mut revoked = outcome;
    revoked.device_keys[0].device_keys.remove(&device);
    assert!(super::accepted_device_evidence(&revoked, &account, device.as_str()).is_none());
    let generation = crate::identity::authoring_generation::AuthoringGeneration {
        authority_model:
            crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
        authority_principal_id: account.principal_id.clone(),
        generation_ref: "7".to_owned(),
    };
    assert!(
        super::persisted_device_authoring_authority_from_outcome(
            &revoked, &account, &device, generation,
        )
        .is_none()
    );
}

#[test]
fn authoring_retains_verified_key_past_lookup_ttl_until_revocation() {
    // Directory writes and negative reads share the session tests' cache fence.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let account = arkret_sdk::AccountId::new(
        "ak:did_core:web:retained-author.example".parse().unwrap(),
        "ak:did_core:web:retained-station.example".parse().unwrap(),
    )
    .to_string();
    let device = "ak:device:0196419b-0000-7000-8000-000000000081";
    let key = super::public_key_from_directory_value(
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    )
    .unwrap();
    let now = arkret_canonical::Timestamp::now();
    let version = super::VerifiedProjectionVersion {
        generation_ref: 1,
        attested_at: now,
        projection_digest: "active".to_owned(),
    };
    assert!(super::store_entry_at_epoch(
        super::cache_epoch(),
        &account,
        device,
        Some(key.clone()),
        Some(arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [81; 32]
        )),
        Some(crate::clock::now_unix_ms() + 60_000),
        Some(version.clone()),
    ));
    {
        let mut cache = super::CACHE.write().unwrap();
        cache
            .get_mut(&super::cache_key(&account, device).unwrap())
            .unwrap()
            .expires_at_ms = 0;
    }
    assert!(matches!(
        super::cached_device_signing_key(&account, device),
        super::CacheLookup::Miss
    ));
    assert_eq!(
        super::retained_device_authoring_key(&account, device),
        Some(key)
    );
    let revoked = super::VerifiedProjectionVersion {
        attested_at: now + jiff::SignedDuration::from_secs(1),
        projection_digest: "revoked".to_owned(),
        ..version
    };
    assert!(super::store_entry_at_epoch(
        super::cache_epoch(),
        &account,
        device,
        None,
        None,
        None,
        Some(revoked),
    ));
    assert!(super::known_device_revoked(&account, device));
    assert!(super::retained_device_authoring_key(&account, device).is_none());
}

#[test]
fn verified_projection_cache_rejects_rollback_conflict_and_revoked_replay() {
    // Directory writes and negative reads share the session tests' cache fence.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:cache-watermark.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station-watermark.example").unwrap(),
    )
    .to_string();
    let key = super::public_key_from_directory_value(
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    )
    .unwrap();
    let at = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let insert = |device: &str, generation_ref, offset, digest: &str| {
        super::store_entry(
            &account,
            device,
            Some(key.clone()),
            None,
            None,
            Some(super::VerifiedProjectionVersion {
                generation_ref,
                attested_at: at + jiff::SignedDuration::from_secs(offset),
                projection_digest: digest.to_owned(),
            }),
        )
    };
    assert!(insert("first", 7, 0, "first-7"));
    assert!(insert("second", 8, 1, "second-8"));
    assert!(!matches!(
        super::cached_device_signing_key(&account, "first"),
        super::CacheLookup::Hit(_)
    ));
    assert!(!insert("first", 7, 2, "late-generation-7"));
    assert!(!insert("second", 8, 0, "late-time"));
    assert!(!insert("second", 8, 1, "conflicting-projection"));
    assert!(!insert("second", 8, 1, "second-8"));
    assert!(insert("second", 8, 2, "fresh-projection"));
    super::invalidate_actor(&account);
    assert!(!insert("second", 8, 2, "fresh-projection"));
    assert!(insert("second", 8, 3, "after-invalidation"));
    assert!(!super::store_entry(
        &account,
        "expired",
        Some(key),
        None,
        Some(crate::clock::now_unix_ms().saturating_sub(1)),
        None
    ));
    super::invalidate_actor(&account);
}

#[test]
fn device_authorization_cache_binds_the_exact_account() {
    // Directory writes and negative reads share the session tests' cache fence.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let full = "did:webvh:zfixture:alice.example";
    let core = crate::mls_api_helpers::principal_core_id(full).expect("core id");
    let device = "ak:device:01904100-0000-7000-8000-0000000000a1";
    let event_id = arkret_sdk::EventId::new(
        "ak:event:AYvJpYtKqkEnnh-tjkBxu6DGwtce4dQAf8RyXfTIRLIj".to_owned(),
    )
    .expect("event id");
    let key = super::public_key_from_directory_value(
        "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
    )
    .expect("key");

    seed_device_authorization_for_test(full, device, key, event_id.clone());
    let account = arkret_sdk::AccountId::new(
        core.clone(),
        crate::operation::authoring_station_id().unwrap(),
    );
    let other = arkret_sdk::AccountId::new(
        core.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );

    assert_eq!(
        cached_device_authorize_event_id(&account.to_string(), device),
        Some(event_id)
    );
    assert_eq!(
        cached_device_authorize_event_id(&other.to_string(), device),
        None
    );
    assert_eq!(
        cached_device_authorize_event_id(core.as_str(), device),
        None
    );
    assert_eq!(cached_device_authorize_event_id(full, device), None);
}
