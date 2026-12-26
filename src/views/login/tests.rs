use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;

#[test]
fn oidc_callback_completion_claims_are_scoped_to_the_transaction_state() {
    let mut claims = OidcCallbackCompletionClaims::default();

    assert!(claims.claim("state-a"));
    assert!(
        !claims.claim("state-a"),
        "a duplicate view mount must not exchange one authorization code twice"
    );
    assert!(
        claims.claim("state-b"),
        "a BFCache-restored wasm instance must accept a later authorization transaction"
    );
    assert!(!claims.claim("state-b"));
}

fn dpop_record_for_seed(seed: [u8; 32]) -> crate::state::DpopDeviceKeyRecord {
    crate::identity::account_auth::grant_dpop::dpop_device_key_record_from_seed(
        &URL_SAFE_NO_PAD.encode(seed),
    )
    .expect("dpop record")
}

fn test_active_account(did: &str, device_id: &str) -> crate::config::ActiveAccountContext {
    let did = arkret_sdk::Did::new(did.to_owned()).unwrap();
    let authority = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&did).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
    );
    crate::config::ActiveAccountContext::new(
        "ak:profile:test".to_owned(),
        authority,
        arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
        arkret_sdk::PrincipalResolutionProjection {
            did,
            method_history_head: "head-test".to_owned(),
            version_id: "version-test".to_owned(),
            resolution_event_ref: "event-test".to_owned(),
            updated_at: "2026-08-22T00:00:00Z".parse().unwrap(),
        },
        arkret_sdk::DeviceId::new(device_id.to_owned()).unwrap(),
        url::Url::parse("https://principal.example").unwrap(),
    )
    .unwrap()
}

fn dummy_grant() -> PersistedSessionGrant {
    let now = arkret_canonical::Timestamp::now();
    PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "test.grant.jwt",
        ),
        session_private_key_pem: "PEM".to_owned(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        granted_scope: Vec::new(),
        account_id: arkret_sdk::AccountId::new(
            crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        device_id: arkret_sdk::DeviceId::new(
            "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
        )
        .unwrap(),
        station_url: url::Url::parse("https://principal.example").unwrap(),
        grant_expires_at: Some(now + jiff::SignedDuration::from_secs(3600)),
        stored_at: now,
        pending_refresh: None,
    }
}

fn pending_handoff_for_test(
    request_id: &str,
    account_handle: &str,
) -> crate::state::PendingAccountHandoff {
    crate::state::PendingAccountHandoff {
        station_url: "https://principal.example".to_owned(),
        gate_account_base_url: "https://auth.example/_arkret/gate/account".to_owned(),
        request_id: request_id.to_owned(),
        oidc_state: None,
        account_handle: account_handle.to_owned(),
        account_subject: Some(arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap()),
        holder_jkt: "holder-jkt".to_owned(),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:principal.example")
            .unwrap(),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        lease_id: Some("lease-1".to_owned()),
        lease_fence: Some(1),
        lease_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
        ),
        identity_creation_state: Some(arkret_sdk::IdentityCreationLeaseState::Active),
        reserved_identity: None,
        identity_abandonment: None,
        retry_after_ms: None,
        device_id: "ak:device:019f0000-0000-7000-8000-000000000001".to_owned(),
        trust_domain: "ak:trust_domain:auth.example".to_owned(),
        bound_principal_id: None,
        bound_pcr: None,
        bound_principal_did: None,
        bound_device_entry_state: None,
    }
}

#[test]
fn callback_handoff_does_not_use_account_handle_as_identity_evidence() {
    let mut store = crate::state::isolated_store_for_tests("foreign-callback-checkpoint");
    let old_handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000010",
        "alice:auth.example",
    );
    let recovery_key = crate::recovery_crypto::generate_recovery_key().unwrap();
    let checkpoint =
        crate::identity::principal_registration::prepare_registration_checkpoint_for_test(
            &old_handoff,
            &old_handoff.device_id,
            &recovery_key,
        )
        .unwrap();
    store
        .set_pending_principal_registration(Some(checkpoint))
        .unwrap();
    let new_handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000010",
        "bob:auth.example",
    );

    persist_pending_account_handoff(&mut store, new_handoff.clone()).unwrap();

    assert!(store.pending_principal_registration().is_some());
    assert_eq!(store.pending_account_handoff(), Some(new_handoff));
}

#[tokio::test]
async fn callback_handoff_checkpoint_can_be_awaited_before_full_page_navigation() {
    let path = std::env::temp_dir().join(format!(
        "inkson-test-callback-handoff-durable-{}.json",
        crate::operation::uuid_v7()
    ));
    let mut store = crate::state::LocalStateStore::with_path(path.clone());
    let handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000013",
        "alice:auth.example",
    );

    persist_pending_account_handoff(&mut store, handoff.clone()).unwrap();
    store.begin_durable_flush().unwrap().wait().await.unwrap();
    drop(store);

    let reopened = crate::state::LocalStateStore::with_path(path);
    assert_eq!(reopened.pending_account_handoff(), Some(handoff));
}

#[test]
fn sign_in_recovers_pending_handoff_holder_from_secure_grant_binding_seed() {
    let mut store = crate::state::isolated_store_for_tests("recover-pending-handoff-holder");
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000011",
        "alice:auth.example",
    );
    let pending_store = crate::secure_key_store::PendingLocalStore::new(
        arkret_sdk::DeviceId::new(handoff.device_id.clone()).unwrap(),
    );
    let seed = pending_store
        .ensure_grant_binding_seed(&secure_store)
        .expect("grant-binding seed")
        .seed;
    let expected = dpop_record_for_seed(seed);
    handoff.holder_jkt = expected.jkt.clone();
    let device_id = handoff.device_id.clone();
    let typed_device_id = arkret_sdk::DeviceId::new(device_id.clone()).unwrap();
    store
        .set_pending_account_handoff(Some(handoff))
        .expect("pending handoff");

    assert!(!store.can_resume_pending_login(&typed_device_id));
    assert!(recover_pending_handoff_for_sign_in(
        &mut store,
        &secure_store,
        &device_id
    ));
    assert_eq!(
        store.dpop_device_key().expect("public holder record").jkt,
        expected.jkt
    );
}

#[test]
fn sign_in_recovers_pending_holder_when_handoff_response_was_lost() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut store = crate::state::isolated_store_for_tests("lost-handoff-response");
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:019f0000-0000-7000-8000-000000000014".to_owned())
            .unwrap();
    let pending_store = crate::secure_key_store::PendingLocalStore::new(device_id.clone());
    store.begin_pending_login(&device_id, None);
    let seed = pending_store
        .ensure_grant_binding_seed(&secure_store)
        .unwrap()
        .seed;
    let expected = dpop_record_for_seed(seed);
    pending_store
        .save_signing_seed(&secure_store, &[17; 32])
        .unwrap();

    assert!(store.pending_account_handoff().is_none());
    assert!(recover_pending_handoff_for_sign_in(
        &mut store,
        &secure_store,
        device_id.as_str()
    ));
    assert_eq!(store.dpop_device_key().unwrap().jkt, expected.jkt);
    assert!(store.resume_pending_login(&device_id));
    assert_eq!(
        store.pending_login().unwrap().dpop_jkt.as_deref(),
        Some(expected.jkt.as_str())
    );
    assert_eq!(
        pending_store
            .load_grant_binding_seed(&secure_store)
            .unwrap()
            .unwrap()
            .seed,
        seed
    );
    assert!(store.pending_account_handoff().is_none());
    assert_eq!(
        pending_store
            .load_signing_seed(&secure_store)
            .unwrap()
            .unwrap()
            .seed,
        [17; 32]
    );
}

#[test]
fn response_loss_resume_rejects_foreign_device_and_holder() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut store = crate::state::isolated_store_for_tests("lost-handoff-owner-mismatch");
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:019f0000-0000-7000-8000-000000000015".to_owned())
            .unwrap();
    let other_device =
        arkret_sdk::DeviceId::new("ak:device:019f0000-0000-7000-8000-000000000016".to_owned())
            .unwrap();
    let pending_store = crate::secure_key_store::PendingLocalStore::new(device_id.clone());
    store.begin_pending_login(&device_id, Some("different-holder"));
    pending_store
        .ensure_grant_binding_seed(&secure_store)
        .unwrap();
    assert!(!recover_pending_handoff_for_sign_in(
        &mut store,
        &secure_store,
        device_id.as_str()
    ));
    assert!(!store.can_resume_pending_login(&device_id));
    assert!(!recover_pending_handoff_for_sign_in(
        &mut store,
        &secure_store,
        other_device.as_str()
    ));
}

#[test]
fn sign_in_starts_fresh_when_pending_handoff_holder_is_missing() {
    let mut store = crate::state::isolated_store_for_tests("missing-pending-handoff-holder");
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000012",
        "alice:auth.example",
    );
    let device_id = handoff.device_id.clone();
    store
        .set_pending_account_handoff(Some(handoff))
        .expect("pending handoff");

    assert!(!recover_pending_handoff_for_sign_in(
        &mut store,
        &secure_store,
        &device_id
    ));
}

#[tokio::test]
async fn accepted_setup_reauthentication_restores_the_original_device_after_pending_cleanup() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(None);
    let mut store = crate::state::isolated_store_for_tests("accepted-setup-reauthentication");
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000019",
        "alice:auth.example",
    );
    let recovery_key = crate::recovery_crypto::generate_recovery_key().unwrap();
    let mut checkpoint =
        crate::identity::principal_registration::prepare_registration_checkpoint_for_test(
            &handoff,
            &handoff.device_id,
            &recovery_key,
        )
        .unwrap();
    let account = test_active_account(checkpoint.did.as_str(), &handoff.device_id);
    handoff.audience_id = account.authority.station_id.clone();
    let pending = crate::secure_key_store::PendingLocalStore::new(account.device_id.clone());
    let holder_seed = pending.ensure_grant_binding_seed(&secure).unwrap().seed;
    let record = dpop_record_for_seed(holder_seed);
    let signer = crate::event_signer::activate_device_signer_from_seed_for_device(
        [23; 32],
        None,
        Some(account.device_id.as_str()),
    )
    .unwrap();
    let signer = crate::event_signer::bind_active_signer_principal_device_id(
        &checkpoint.did,
        account.device_id.as_str(),
    )
    .unwrap()
    .unwrap_or(signer);
    let holder = crate::identity::account_auth::grant_dpop::device_handle_from_seed(
        &record.seed_b64,
        &record.jkt,
    )
    .unwrap();
    checkpoint = crate::identity::principal_registration::prepare_genesis_draft(
        &checkpoint,
        &recovery_key,
        format!("did:key:{}", signer.public_key_multibase().unwrap()),
        crate::identity::did_key::encode_x25519_multibase(&[31; 32]),
        signer.as_ref(),
        &holder,
        handoff.audience_id.clone(),
    )
    .unwrap();
    checkpoint.stage = crate::state::PendingPrincipalRegistrationStage::Accepted;
    handoff.holder_jkt = record.jkt.clone();
    handoff.lease_expires_at =
        Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(20));
    pending.save_signing_seed(&secure, &[23; 32]).unwrap();
    store.begin_pending_login(&account.device_id, Some(&record.jkt));
    store
        .set_pending_account_handoff(Some(handoff.clone()))
        .unwrap();
    store
        .set_pending_principal_registration(Some(checkpoint.clone()))
        .unwrap();
    let prepared =
        prepare_completed_login_dpop_key(&secure, &account, account.device_id.as_str(), &record)
            .await
            .unwrap();
    commit_completed_login_dpop_key(&mut store, &secure, &account, &record, prepared).unwrap();
    assert_eq!(
        pending.load_signing_seed(&secure).unwrap().unwrap().seed,
        [23; 32],
        "account acceptance must retain the signer until readiness commits"
    );
    store.switch_active_account(&account).unwrap();
    let unit = checkpoint.pcr_genesis_unit.clone().unwrap();
    let realm_id = unit.create().require_realm_id().unwrap().clone();
    store
        .set_recovery_material_evidence(Some(crate::state::RecoveryMaterialEvidence {
            account_id: account.authority.clone(),
            principal_did: checkpoint.did.clone(),
            device_id: account.device_id.clone(),
            principal_control_realm_id: realm_id.clone(),
            pcr_genesis_unit: unit,
            pcr_genesis_commits: [0, 1, 2].map(|position| arkret_wire::CommittedEventRef {
                event_id: arkret_sdk::EventId::new(
                    "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                )
                .unwrap(),
                commit_id: arkret_sdk::StreamCommitId::from_digest([1; 32]),
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                },
                stream_position: position,
            }),
            controller_authority: Some(account.authority.clone()),
        }))
        .unwrap();
    // Reproduce the previous implementation, then a replacement pending login.
    pending.delete(&secure).unwrap();
    let replacement =
        arkret_sdk::DeviceId::new("ak:device:019f0000-0000-7000-8000-000000000099".to_owned())
            .unwrap();
    store.begin_pending_login(&replacement, None);
    assert!(store.pending_principal_registration().is_none());
    let retained =
        prepare_retained_account_sign_in(&secure, store.retained_account_state().unwrap(), None)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(retained.device_id, account.device_id);
    let (old_handoff, old_checkpoint, restored_record) = retained.onboarding.unwrap();
    assert_eq!(old_checkpoint, checkpoint);
    assert_eq!(restored_record.jkt, record.jkt);
    assert_eq!(
        pending.load_signing_seed(&secure).unwrap().unwrap().seed,
        [23; 32]
    );
    assert_eq!(
        pending
            .load_grant_binding_seed(&secure)
            .unwrap()
            .unwrap()
            .seed,
        holder_seed
    );
    assert_eq!(
        crate::identity::account_auth::registration_checkpoint_disposition(
            &old_checkpoint,
            Some(&old_handoff),
            arkret_canonical::Timestamp::now()
        ),
        garth::RegistrationCheckpointDisposition::ContinuesIdentityCreation
    );
    // A fresh authenticated Bound response must retain this exact continuation.
    let mut bound = old_handoff;
    bound.request_id = "ak:request:019f0000-0000-7000-8000-000000000020".to_owned();
    bound.bound_principal_id = Some(account.authority.principal_id.clone());
    bound.bound_principal_did = Some(account.did().clone());
    bound.lease_id = None;
    bound.lease_fence = None;
    bound.lease_expires_at = None;
    bound.identity_creation_state = None;
    bound.reserved_identity = None;
    store
        .set_pending_principal_registration(Some(old_checkpoint))
        .unwrap();
    crate::identity::account_auth::persist_reconciled_handoff(&mut store, bound.clone()).unwrap();
    assert!(
        crate::identity::account_auth::checkpoint_continues_bound_creation(
            &store.pending_principal_registration().unwrap(),
            &bound
        )
    );
    // Earlier versions could prune the expired checkpoint. The accepted device
    // evidence still supplies a candidate for server-verified session issuance.
    let (authority, mut state) = store.retained_account_state().unwrap().unwrap();
    state.pending_principal_registration = None;
    let candidate = prepare_retained_account_sign_in(&secure, Some((authority, state)), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(candidate.device_id, account.device_id);
    assert_eq!(candidate.principal_did, *account.did());
    assert!(candidate.onboarding.is_none());
}

#[tokio::test]
async fn retained_setup_reauthentication_rejects_a_foreign_holder_and_creation() {
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000021",
        "alice:auth.example",
    );
    let mut checkpoint =
        crate::identity::principal_registration::prepare_registration_checkpoint_for_test(
            &handoff,
            &handoff.device_id,
            &crate::recovery_crypto::generate_recovery_key().unwrap(),
        )
        .unwrap();
    checkpoint.stage = crate::state::PendingPrincipalRegistrationStage::Accepted;
    let account = test_active_account(checkpoint.did.as_str(), &handoff.device_id);
    handoff.audience_id = account.authority.station_id.clone();
    let user = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    user.save_device_id(&secure, &account.device_id).unwrap();
    user.save_signing_seed(&secure, &[23; 32]).unwrap();
    user.save_grant_binding_seed_b64url_durable(&secure, &URL_SAFE_NO_PAD.encode([7; 32]))
        .await
        .unwrap();
    let state = crate::state::ClientLocalState {
        pending_principal_registration: Some(checkpoint.clone()),
        pending_account_handoff: Some(handoff),
        ..Default::default()
    };
    assert!(
        prepare_retained_account_sign_in(
            &secure,
            Some((account.authority.clone(), state.clone())),
            None
        )
        .await
        .is_err()
    );
    let mut foreign = checkpoint;
    foreign.did = arkret_sdk::Did::new("did:web:other.example").unwrap();
    assert!(
        prepare_retained_account_sign_in(&secure, Some((account.authority, state)), Some(&foreign))
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn session_status_signed_out_without_token_or_grant() {
    assert_eq!(compute_session_status("", None), "signed-out");
    // Whitespace-only token counts as no token.
    assert_eq!(compute_session_status("   ", None), "signed-out");
}

#[test]
fn session_status_session_expired_when_grant_outlives_token() {
    // Soft-logout state: the live credential is absent but the grant is
    // still present. Refresh button can restore/rotate it.
    let grant = dummy_grant();
    assert_eq!(compute_session_status("", Some(&grant)), "session-expired");
}

#[test]
fn session_status_signed_in_when_token_present() {
    let grant = dummy_grant();
    assert_eq!(
        compute_session_status("nonempty.token", Some(&grant)),
        "signed-in"
    );
    // Token without grant (dev-login style) is also signed-in.
    assert_eq!(compute_session_status("dev.token", None), "signed-in");
}

#[test]
fn failed_callback_prompts_fresh_sign_in() {
    assert_eq!(
        discard_failed_oidc_callback("Account Authority handoff failed".to_owned()),
        "Account Authority handoff failed Start sign-in again."
    );
}

fn api_exchange_error(status: u16, code: &str) -> garth::Error {
    garth::Error::Api {
        status,
        error: Box::new(arkret_sdk::Problem::from_code(code, "fixture")),
        retry_after: None,
    }
}

#[test]
fn returning_session_errors_preserve_retry_setup_and_security_boundaries() {
    assert!(matches!(
        classify_returning_session_exchange_error(garth::Error::Http("offline".to_owned())),
        ReturningSessionExchangeError::Retryable(_)
    ));
    for code in [
        arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
        arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_EXPIRED,
        arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_TERMINAL,
    ] {
        let problem = crate::api_error::replay_fixture(code);
        assert_eq!(problem.diagnostic_code(), code);
        for status in [problem.status, 503] {
            let error = garth::Error::Api {
                status,
                error: Box::new(problem.clone()),
                retry_after: None,
            };
            assert!(matches!(
                classify_returning_session_exchange_error(error),
                ReturningSessionExchangeError::Fatal(_)
            ));
        }
    }
    for status in [429, 503] {
        assert!(matches!(
            classify_returning_session_exchange_error(api_exchange_error(
                status,
                "auth_unavailable"
            )),
            ReturningSessionExchangeError::Retryable(_)
        ));
    }
    assert!(matches!(
        classify_returning_session_exchange_error(api_exchange_error(
            403,
            arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED,
        )),
        ReturningSessionExchangeError::DeviceSetupRequired(_)
    ));
    assert!(matches!(
        classify_returning_session_exchange_error(api_exchange_error(
            403,
            arkret_wire::ReasonCode::DEVICE_REVOKED,
        )),
        ReturningSessionExchangeError::Blocked(ReturningDeviceBlockReason::Revoked, _)
    ));
    assert!(matches!(
        classify_returning_session_exchange_error(api_exchange_error(
            403,
            arkret_wire::ReasonCode::DEVICE_GENERATION_FENCED,
        )),
        ReturningSessionExchangeError::Blocked(ReturningDeviceBlockReason::GenerationFenced, _)
    ));
    assert!(matches!(
        classify_returning_session_exchange_error(api_exchange_error(
            404,
            arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN,
        )),
        ReturningSessionExchangeError::Fatal(message)
            if message.contains("No new identity was created")
                && message.contains("recovery or diagnostics")
    ));
    assert!(matches!(
        classify_returning_session_exchange_error(api_exchange_error(
            401,
            arkret_sdk::error_codes::ErrorCode::SIGNATURE_INVALID,
        )),
        ReturningSessionExchangeError::Fatal(_)
    ));
}

#[test]
fn returning_verification_retries_transport_but_not_invalid_evidence() {
    assert_eq!(
        returning_callback_resume_url(
            "http://127.0.0.1:8080/auth/callback?code=secret&state=old#fragment",
            "bound state"
        )
        .unwrap(),
        "http://127.0.0.1:8080/auth/callback?state=bound+state"
    );
    use arkret_sdk::http_client::Error;
    for status in [429, 503] {
        let error = anyhow::Error::new(Error::Api {
            status,
            error: Box::new(arkret_sdk::Problem::from_code(
                "temporarily_unavailable",
                "fixture",
            )),
            retry_after: None,
        })
        .context("current principal");
        assert!(matches!(
            classify_returning_verification_error("verification", error),
            ReturningSessionExchangeError::Retryable(_)
        ));
    }
    assert!(matches!(
        classify_returning_verification_error("verification", Error::Http("offline".into()).into()),
        ReturningSessionExchangeError::Retryable(_)
    ));
    for error in [
        anyhow::anyhow!("503 in untrusted evidence is not a transport status"),
        Error::Api {
            status: 403,
            error: Box::new(arkret_sdk::Problem::from_code("device_revoked", "fixture")),
            retry_after: None,
        }
        .into(),
        Error::Protocol("authorization event mismatch".into()).into(),
    ] {
        assert!(matches!(
            classify_returning_verification_error("verification", error),
            ReturningSessionExchangeError::Fatal(_)
        ));
    }
}

#[test]
fn oidc_callback_restores_bootstrap_device_seed_scope() {
    let authority = arkret_sdk::AccountId::new(
        crate::mls_api_helpers::principal_core_id("did:web:old.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
    );
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000000".to_owned())
            .unwrap();
    let _scope =
        crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&authority, &device_id)));
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(None);

    restore_oidc_callback_device_seed_scope("ak:device:01964137-0000-7000-8000-000000000001")
        .expect("pending local store");

    assert_eq!(crate::secure_key_store::active_device_seed_scope(), None);
    assert_eq!(
        crate::secure_key_store::pending_login_device_id()
            .as_ref()
            .map(arkret_sdk::DeviceId::as_str),
        Some("ak:device:01964137-0000-7000-8000-000000000001")
    );
}

#[test]
fn account_first_sign_in_has_no_returning_principal() {
    assert_eq!(returning_sign_in_principal("").unwrap(), None);
}

#[test]
fn returning_sign_in_keeps_the_resolvable_principal_assertion() {
    let actor = "did:webvh:z6mkfixture:alice.example";

    assert_eq!(
        returning_sign_in_principal(actor)
            .unwrap()
            .expect("returning principal")
            .as_str(),
        actor
    );
}

#[test]
fn core_only_profile_is_not_repaired_into_resolution_material() {
    let principal = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();
    let principal_core = arkret_sdk::project_did_to_core_id(&principal).unwrap();
    assert!(returning_sign_in_principal(principal_core.as_str()).is_err());
}

#[test]
fn returning_handoff_resume_is_bound_to_the_exact_coauth_callback() {
    let mut handoff = pending_handoff_for_test(
        "ak:request:019f0000-0000-7000-8000-000000000013",
        "alice:auth.example",
    );
    handoff.oidc_state = Some("state-a".to_owned());
    handoff.bound_principal_id =
        Some(arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap());
    handoff.bound_principal_did =
        Some(arkret_sdk::Did::new("did:web:alice.example".to_owned()).unwrap());

    assert!(can_resume_returning_handoff_for_callback(
        &handoff,
        "state-a",
        &handoff.device_id,
        &handoff.holder_jkt,
        &handoff.gate_account_base_url,
    ));
    assert!(
        !can_resume_returning_handoff_for_callback(
            &handoff,
            "state-b",
            &handoff.device_id,
            &handoff.holder_jkt,
            &handoff.gate_account_base_url,
        ),
        "a new Coauth callback must observe its newly selected account"
    );
}

#[test]
fn bound_handoff_uses_returning_device_only_for_the_same_account() {
    let alice = arkret_sdk::Did::new("did:web:alice.example".to_owned()).unwrap();
    let bob = arkret_sdk::Did::new("did:web:bob.example".to_owned()).unwrap();
    let device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001".to_owned())
            .unwrap();
    let disposition = AccountHandoffDisposition::Bound {
        principal_control_realm_id: arkret_wire::RealmId::new(
            "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
        )
        .unwrap(),
        principal_id: arkret_sdk::project_did_to_core_id(&alice).unwrap(),
        did: alice.clone(),
    };

    assert_eq!(
        authenticated_account_route(&disposition, Some(&alice), Some(&device)),
        AuthenticatedAccountRoute::ReturningSession(device.clone()),
    );
    assert_eq!(
        authenticated_account_route(&disposition, Some(&bob), Some(&device)),
        AuthenticatedAccountRoute::DeviceSetupRequired,
        "a different Coauth account must enter device setup",
    );
    assert_eq!(
        authenticated_account_route(&disposition, Some(&alice), None),
        AuthenticatedAccountRoute::DeviceSetupRequired,
        "a matching account without durable device material is a new device",
    );
}

#[test]
fn server_identity_creation_states_ignore_local_returning_candidates() {
    let principal = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();
    let device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001".to_owned())
            .unwrap();
    let active = AccountHandoffDisposition::IdentityCreationActive(Box::new(
        arkret_sdk::IdentityCreationLease {
            identity_creation_lease_handle: "lease-fixture".to_owned(),
            fence: 1,
            state: arkret_sdk::IdentityCreationLeaseState::Active,
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
            reserved_identity: None,
        },
    ));
    let busy = AccountHandoffDisposition::IdentityCreationBusy {
        retry_after_ms: 1_000,
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
    };

    assert_eq!(
        authenticated_account_route(&active, Some(&principal), Some(&device)),
        AuthenticatedAccountRoute::IdentityCreation,
    );
    assert_eq!(
        authenticated_account_route(&busy, Some(&principal), Some(&device)),
        AuthenticatedAccountRoute::IdentityCreationBusy,
    );
}

#[tokio::test]
async fn fresh_sign_in_ignores_saved_identity_and_resumable_pending_device() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(None);
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let account = test_active_account("did:web:alice.example", &crate::config::new_device_id());
    let user = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    user.save_device_id(&secure, &account.device_id).unwrap();
    user.save_signing_seed(&secure, &[41; 32]).unwrap();
    let mut store = crate::state::isolated_store_for_tests("fresh-plan");
    let prior = arkret_sdk::DeviceId::new(crate::config::new_device_id()).unwrap();
    store.begin_pending_login(&prior, None);
    let pending = crate::secure_key_store::PendingLocalStore::new(prior.clone());
    pending.ensure_grant_binding_seed(&secure).unwrap();
    pending.save_signing_seed(&secure, &[17; 32]).unwrap();
    let shared = crate::presentation::SharedStateStore::new(store);
    let plan = prepare_sign_in_plan(
        SignInMode::Fresh,
        &shared,
        &secure,
        Some(&account),
        Some(&account),
    )
    .await
    .unwrap();
    assert!(plan.expected_principal.is_none());
    assert!(plan.expected_device.is_none());
    assert!(plan.resume_device.is_none());
    assert!(shared.read(|store| store.dpop_device_key().is_none()));
    let normal = prepare_sign_in_plan(
        SignInMode::Resume,
        &shared,
        &secure,
        Some(&account),
        Some(&account),
    )
    .await
    .unwrap();
    assert_eq!(normal.resume_device.as_deref(), Some(prior.as_str()));
    assert_eq!(normal.expected_device, Some(account.device_id));
    assert_eq!(
        user.load_signing_seed(&secure).unwrap().unwrap().seed,
        [41; 32]
    );
}

#[test]
fn returning_sign_in_requires_the_durable_device_identity_key() {
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let account = test_active_account(
        "did:web:alice.example",
        "ak:device:01964137-0000-7000-8000-000000000001",
    );
    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    user_store
        .save_device_id(&secure_store, &account.device_id)
        .unwrap();

    assert_eq!(
        returning_device_id(&secure_store, &account).unwrap(),
        None,
        "a public device id without its long-term signing key is a new device"
    );

    user_store
        .save_signing_seed(&secure_store, &[41_u8; 32])
        .unwrap();
    assert_eq!(
        returning_device_id(&secure_store, &account)
            .unwrap()
            .as_deref(),
        Some(account.device_id.as_str()),
        "the typed profile and secure scope select the same device"
    );
}

#[tokio::test]
async fn completed_login_promotes_verified_authority_and_preserves_device_key() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(None);
    let mut store = crate::state::isolated_store_for_tests("completed-login-dpop-key");
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    let device = "ak:device:01964137-0000-7000-8000-000000000001";
    let account = test_active_account("did:web:alice.example", device);
    let pending_device = "ak:device:01964137-0000-7000-8000-000000000002";
    let pending_device_id = arkret_sdk::DeviceId::new(pending_device.to_owned()).unwrap();
    let old_seed = [3_u8; 32];
    let new_record = dpop_record_for_seed([7_u8; 32]);

    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    user_store
        .save_signing_seed(&secure_store, &old_seed)
        .expect("old account seed");
    store.begin_pending_login(&pending_device_id, Some(&new_record.jkt));

    let prepared =
        prepare_completed_login_dpop_key(&secure_store, &account, pending_device, &new_record)
            .await
            .expect("prepare completed login dpop");
    assert!(
        store.active_principal_id().is_none(),
        "fallible secure preparation must not switch the public account"
    );
    let mut grant = dummy_grant();
    grant.account_id = account.authority.clone();
    grant.device_id = account.device_id.clone();
    promote_completed_login_state(
        &mut store,
        &secure_store,
        &account,
        &new_record,
        prepared,
        Some("alice"),
        grant.clone(),
    )
    .expect("promote completed login");
    store.begin_durable_flush().unwrap().wait().await.unwrap();
    consume_completed_login_pending_store(
        &secure_store,
        &crate::secure_key_store::PendingLocalStore::new(pending_device_id),
    )
    .unwrap();

    assert_eq!(store.active_authority(), Some(account.authority.clone()));
    assert_eq!(
        store.known_profile_id_for_authority(&account.authority),
        Some(account.profile_id.clone())
    );
    assert_eq!(store.load().primary_handle, "alice");
    assert_eq!(store.session_grant(), Some(grant));
    assert!(store.pending_login().is_none());

    let loaded_seed = user_store
        .load_signing_seed(&secure_store)
        .expect("load account seed")
        .expect("account seed");
    assert_eq!(loaded_seed.seed, old_seed);
    let grant_binding = crate::secure_key_store::load_grant_binding_seed(&secure_store)
        .expect("load grant-binding seed")
        .expect("grant-binding seed");
    assert_eq!(grant_binding.seed, [7_u8; 32]);
    let loaded_record = store
        .load_dpop_device_key_with_secure_store(&secure_store)
        .expect("load account dpop")
        .expect("account dpop");
    assert_eq!(loaded_record.jkt, new_record.jkt);
    let public_record = store.dpop_device_key().expect("public dpop");
    assert_eq!(public_record.jkt, new_record.jkt);
    assert!(public_record.seed_b64.is_empty());
}

#[test]
fn authenticated_account_uses_its_saved_signer_independently_of_selection() {
    let alice = test_active_account(
        "did:web:alice.example",
        "ak:device:01964137-0000-7000-8000-000000000001",
    );
    let bob = test_active_account(
        "did:web:bob.example",
        "ak:device:01964137-0000-7000-8000-000000000002",
    );
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut profiles = crate::config::MultiProfileConfig::default();
    for account in [&bob, &alice] {
        let mut profile = crate::config::AccountProfile::new(account.clone(), String::new());
        profile.account.profile_id = account.device_id.to_string();
        profiles.upsert_and_activate(profile).unwrap();
    }
    let keys =
        crate::secure_key_store::UserLocalStore::new(bob.authority.clone(), bob.device_id.clone())
            .unwrap();
    keys.save_device_id(&secure, &alice.device_id).unwrap();
    assert!(saved_device_route(&profiles, &bob.authority, &secure).is_err());
    keys.save_device_id(&secure, &bob.device_id).unwrap();
    assert_eq!(
        saved_device_route(&profiles, &bob.authority, &secure).unwrap(),
        Some(AuthenticatedAccountRoute::DeviceSetupRequired)
    );
    keys.save_signing_seed(&secure, &[43; 32]).unwrap();
    assert_eq!(
        saved_device_route(&profiles, &bob.authority, &secure).unwrap(),
        Some(AuthenticatedAccountRoute::ReturningSession(
            bob.device_id.clone()
        ))
    );
    let foreign = arkret_sdk::AccountId::new(
        bob.authority.principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:other.example".to_owned()).unwrap(),
    );
    assert_eq!(
        saved_device_route(&profiles, &foreign, &secure).unwrap(),
        None
    );
    assert_eq!(
        profiles.active().unwrap().account.authority,
        alice.authority
    );
    assert_eq!(
        keys.load_signing_seed(&secure).unwrap().unwrap().seed,
        [43; 32]
    );
}

#[test]
fn superseded_redirect_and_cancelled_pairing_cannot_take_back_the_saved_account() {
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut store = crate::state::isolated_store_for_tests("superseded-login-owner");
    let account = test_active_account(
        "did:web:alice.example",
        "ak:device:01964137-0000-7000-8000-000000000001",
    );
    store.switch_active_account(&account).unwrap();
    let pending =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000002".to_owned())
            .unwrap();
    store.begin_account_switch_login(&pending).unwrap();
    let old_tab = store.clone();
    store
        .bind_login_redirect(pending.as_str(), "older".into())
        .unwrap();
    store
        .bind_login_redirect(pending.as_str(), "later".into())
        .unwrap();
    assert!(!old_tab.owns_login_redirect(pending.as_str(), "older"));
    assert!(store.owns_login_redirect(pending.as_str(), "later"));
    store.switch_saved_account(&account).unwrap();
    assert!(!old_tab.owns_login_redirect(pending.as_str(), "later"));
    assert_eq!(store.active_authority(), Some(account.authority));
}
