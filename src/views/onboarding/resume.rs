//! Resuming an interrupted account setup.
//!
//! Setup can be interrupted after any durable stage, so the panel has to
//! reconstruct what the previous run already accepted before it decides what is
//! left to do. Collecting that inventory, reissuing the accepted session and
//! restoring the runtime it implies are all reads and network calls, not view
//! concerns.
use anyhow::Context as _;

use super::*;
pub(super) async fn recover_bound_principal_device(
    handoff: &crate::state::PendingAccountHandoff,
    principal_did: &arkret_sdk::Did,
    replacement_device_id: &str,
    recovery_words: &str,
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<(
    crate::mls::account_recovery::CompletedFreshDeviceRecovery,
    CompletedIdentityCreation,
)> {
    if replacement_device_id != handoff.device_id {
        anyhow::bail!("replacement device does not match the authenticated account handoff");
    }
    let account_id = arkret_sdk::AccountId::new(
        handoff
            .bound_principal_id
            .clone()
            .context("recovery handoff has no principal")?,
        handoff.audience_id.clone(),
    );
    let pcr = handoff
        .bound_pcr
        .as_ref()
        .context("refresh authenticated handoff to obtain the Account PCR")?
        .clone();
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(principal_did)? == account_id.principal_id
            && handoff.bound_principal_did.as_ref() == Some(principal_did),
        "authenticated handoff conflicts with principal DID"
    );
    crate::config::LocalConfigStore::default().verify_recovery_pin(&account_id, &pcr)?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let checkpoint_slot = recovery_checkpoint_slot(handoff)?;
    let checkpoint = read_recovery_head(secure.as_ref(), &checkpoint_slot)?;
    let expected_pcr = crate::mls::account_recovery::RecoveryPcr {
        realm: &pcr,
        head: checkpoint.as_ref(),
    };
    activate_recovery_replacement_signer(handoff).await?;
    crate::event_signer::bind_active_signer_principal_device_id(
        principal_did,
        replacement_device_id,
    )?;
    let expected_device = arkret_sdk::DeviceId::new(replacement_device_id.to_owned())?;
    if let Some(mut completed) =
        crate::mls::account_recovery::load_completed_pending_pcr_policy_recovery(
            &account_id,
            &expected_device,
            &expected_pcr,
        )
        .await?
    {
        let account = issue_recovery_completion_grant(
            handoff,
            &completed.transaction_id,
            state_store.clone(),
        )
        .await?;
        completed.standard_grant_installed = true;
        return Ok((completed, account));
    }
    if let Some(receipt) = crate::mls::account_recovery::load_signed_pending_pcr_policy_recovery(
        &account_id,
        &expected_device,
        &expected_pcr,
    )
    .await?
    {
        let pending = crate::security_transaction::PendingFreshDeviceRecovery::capture(
            &receipt.transaction_id,
        )?;
        match issue_recovery_completion_grant(handoff, &receipt.transaction_id, state_store.clone())
            .await
        {
            Ok(account) => {
                let completed = crate::mls::account_recovery::CompletedFreshDeviceRecovery {
                    transaction_id: receipt.transaction_id.clone(),
                    standard_grant_installed: true,
                    pending,
                    readiness: crate::fresh_device_recovery::RecoveryReadinessEvidence {
                        transaction_id: receipt.transaction_id.clone(),
                        terminal_receipt_id: receipt.receipt_id,
                        authorization_event_id: receipt.recovery_unit.events[1]
                            .event
                            .event_id
                            .clone(),
                    },
                };
                return Ok((completed, account));
            }
            Err(error) => {
                // A confirmed missing completion permits only retrying this
                // SAME frozen R while its original grant remains usable. It
                // never discards R or starts another recovery intent. Other
                // unknown outcomes remain pending for AA reconciliation.
                let absent = matches!(error.downcast_ref::<arkret_sdk::http_client::Error>(),
                    Some(arkret_sdk::http_client::Error::Api{error,..}) if error.code()==arkret_wire::ErrorCode::FAILED_PRECONDITION);
                if !absent {
                    return Err(error);
                }
            }
        }
    }
    let (api, recovery_grant_ref, recovery_grant_jkt, grant_expiry, authority_bundle) =
        issue_recovery_session_transport(handoff, state_store.clone()).await?;
    if let Some(mut completed) = crate::mls::account_recovery::resume_pending_pcr_policy_recovery(
        &api,
        &account_id,
        &expected_device,
        &expected_pcr,
    )
    .await?
    {
        let account = issue_recovery_completion_grant(
            handoff,
            &completed.transaction_id,
            state_store.clone(),
        )
        .await?;
        completed.standard_grant_installed = true;
        return Ok((completed, account));
    }
    let mut view = api.get_recovery_policy().await?;
    view.validate_for_pcr(&account_id, &pcr)?;
    crate::recovery_flow::verify_discovered_policy(&view, &authority_bundle, principal_did).await?;
    record_recovery_head(
        secure.as_ref(),
        &checkpoint_slot,
        view.authority_stream_head
            .as_ref()
            .context("missing PCR head")?,
        false,
    )
    .await?;
    let mut policy = crate::recovery_flow::active_recovery_policy(&view)
        .ok_or_else(|| anyhow::anyhow!("the identity has no active Recovery Key policy"))?;
    let signer =
        crate::event_signer::active_signer().context("replacement device signer is unavailable")?;
    anyhow::ensure!(
        signer.device_id() == Some(replacement_device_id),
        "replacement device signer changed"
    );
    let requesting_key = arkret_sdk::DidKey::new(format!(
        "did:key:{}",
        signer
            .public_key_multibase()
            .context("replacement device public key is unavailable")?
    ))
    .map_err(anyhow::Error::msg)?;
    let mut possession = arkret_models_crypto::RecoveryDevicePossessionTranscript {
        schema: arkret_wire::DomainSeparationId::IDENTITY_RECOVERY_DEVICE_POSSESSION_V1.to_owned(),
        session_grant_ref: recovery_grant_ref,
        session_grant_cnf_jkt: arkret_sdk::Base64UrlString::new(recovery_grant_jkt)
            .map_err(anyhow::Error::msg)?,
        requesting_device_public_key_did: requesting_key.clone(),
        request_id: arkret_sdk::RequestId::new(handoff.request_id.clone())?,
        account_id: arkret_sdk::AccountId::new(
            handoff
                .bound_principal_id
                .clone()
                .context("bound recovery handoff has no principal id")?,
            handoff.audience_id.clone(),
        ),
        requesting_device_id: arkret_sdk::DeviceId::new(replacement_device_id.to_owned())?,
        trust_domain: arkret_sdk::TrustDomainId::new(handoff.trust_domain.clone())?,
        expected_recovery_policy_ref: Some(arkret_models_crypto::RecoveryPolicyRef {
            policy_id: policy.policy_id.clone(),
            policy_revision: policy.policy_revision,
        }),
    };
    let signature = signer.sign_raw(&possession.signing_bytes()?)?;
    // A lost create reply must replay the very same signed nonce and time window.
    let mut slot = format!(
        "recovery-create-{}",
        arkret_canonical::canonical_sha256(&possession)?
    );
    let mut create = arkret_models_crypto::RecoverySessionCreateRequestBody {
        recovery_proof: None,
        request_id: possession.request_id.clone(),
        account_id: possession.account_id.clone(),
        requesting_device_id: possession.requesting_device_id.clone(),
        requesting_device_public_key_did: possession.requesting_device_public_key_did.clone(),
        requesting_device_signature: arkret_sdk::Base64UrlString::new(
            arkret_sdk::canonical::base64url_encode(signature),
        )
        .map_err(anyhow::Error::msg)?,
        trust_domain: possession.trust_domain.clone(),
        expected_recovery_policy_ref: possession.expected_recovery_policy_ref.clone(),
    };
    if let Some(bytes) = secure.get_secret_bytes(&slot)? {
        create.recovery_proof = serde_json::from_slice(bytes.as_ref())?;
    } else {
        create.recovery_proof = crate::recovery_flow::build_inline_unlock(
            &view,
            &possession,
            recovery_words,
            grant_expiry,
        )?;
        secure
            .store_secret_bytes_durable(&slot, &serde_json::to_vec(&create.recovery_proof)?)
            .await?;
    }
    let session = match api.create_recovery_session(&create).await {
        Ok(session) => session,
        Err(error)
            if create.recovery_proof.is_some()
                && crate::api_error::api_error_status_and_envelope(&error).is_some_and(
                    |(status, problem)| {
                        status.as_u16() == 409
                            && problem
                                .extensions
                                .get("reason_code")
                                .and_then(serde_json::Value::as_str)
                                == Some("recovery_policy_mismatch")
                    },
                ) =>
        {
            // The server rejected before reserving this grant. A policy rotation
            // also invalidates the original device possession signature.
            let refreshed = api.get_recovery_policy().await?;
            refreshed.validate_for_pcr(&account_id, &pcr)?;
            view.check_successor(
                refreshed
                    .authority_stream_head
                    .as_ref()
                    .context("missing refreshed PCR head")?,
            )?;
            crate::recovery_flow::verify_discovered_policy(
                &refreshed,
                &authority_bundle,
                principal_did,
            )
            .await?;
            record_recovery_head(
                secure.as_ref(),
                &checkpoint_slot,
                refreshed
                    .authority_stream_head
                    .as_ref()
                    .context("missing refreshed PCR head")?,
                true,
            )
            .await?;
            view = refreshed;
            policy = crate::recovery_flow::active_recovery_policy(&view)
                .context("the identity no longer has an active recovery policy")?;
            possession.expected_recovery_policy_ref =
                Some(arkret_models_crypto::RecoveryPolicyRef {
                    policy_id: policy.policy_id.clone(),
                    policy_revision: policy.policy_revision,
                });
            create.expected_recovery_policy_ref = possession.expected_recovery_policy_ref.clone();
            create.requesting_device_signature =
                arkret_sdk::Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
                    signer.sign_raw(&possession.signing_bytes()?)?,
                ))
                .map_err(anyhow::Error::msg)?;
            let refreshed_slot = format!(
                "recovery-create-{}",
                arkret_canonical::canonical_sha256(&possession)?
            );
            if slot != refreshed_slot {
                secure.delete_secret_durable(&slot).await?;
                slot = refreshed_slot;
            }
            create.recovery_proof = None;
            secure.store_secret_bytes_durable(&slot, b"null").await?;
            api.create_recovery_session(&create).await?
        }
        Err(error) => return Err(error),
    };
    anyhow::ensure!(
        session.requesting_device_public_key_did == requesting_key
            && session.request_id == create.request_id
            && session.account_id == create.account_id
            && session.requesting_device_id == create.requesting_device_id,
        "recovery session changed its create identity or replacement device public key"
    );
    view.check_successor(&session.realm_stream_head)?;
    record_recovery_head(
        secure.as_ref(),
        &checkpoint_slot,
        &session.realm_stream_head,
        false,
    )
    .await?;
    use crate::mls::account_recovery::RecoveryAuthorization;
    let (transcript, request, proof_outcome);
    let authorization = if let Some(inline) = &create.recovery_proof {
        transcript = inline.transcript(possession.clone());
        RecoveryAuthorization::Inline(&transcript)
    } else {
        let proof = crate::recovery_flow::build_recovery_unlock_proof_from_words(
            &session,
            &policy,
            recovery_words,
        )?;
        if session.state == arkret_sdk::RecoverySessionState::Pending
            && let Some(ms) = policy.policy.cooldown_ms
        {
            let earliest = session
                .created_at
                .checked_add(jiff::SignedDuration::from_millis(i64::try_from(ms)?))
                .context("invalid recovery cooldown")?;
            anyhow::ensure!(
                earliest < session.expires_at,
                "recovery cooldown exceeds the grant window"
            );
            if let Ok(delay) = std::time::Duration::try_from(earliest - crate::clock::now_utc()) {
                crate::runtime_helpers::sleep_for(delay).await;
            }
            anyhow::ensure!(
                crate::clock::now_utc() < session.expires_at,
                "recovery session expired while waiting"
            );
        }
        request = arkret_models_crypto::RecoverySessionProofSubmitRequestBody { proof };
        proof_outcome = api
            .submit_recovery_proof(session.recovery_session_id.as_str(), &request)
            .await?;
        RecoveryAuthorization::Submitted(&request.proof, &proof_outcome)
    };
    let mut completed = crate::mls::account_recovery::execute_pcr_policy_recovery(
        &api,
        principal_did,
        &session,
        authorization,
        &policy,
        recovery_words,
    )
    .await?;
    secure.delete_secret_durable(&slot).await?;
    let account =
        issue_recovery_completion_grant(handoff, &completed.transaction_id, state_store.clone())
            .await?;
    completed.standard_grant_installed = true;
    Ok((completed, account))
}
fn recovery_checkpoint_slot(
    handoff: &crate::state::PendingAccountHandoff,
) -> anyhow::Result<String> {
    Ok(format!("head-{}", recovery_onboarding_slot(handoff)?))
}

fn read_recovery_head(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    slot: &str,
) -> anyhow::Result<Option<arkret_wire::CommitStreamHead>> {
    Ok(store
        .get_secret_bytes(slot)?
        .map(|bytes| serde_json::from_slice(bytes.as_ref()))
        .transpose()?)
}

async fn record_recovery_head(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    slot: &str,
    next: &arkret_wire::CommitStreamHead,
    require_advance: bool,
) -> anyhow::Result<()> {
    let raw = store.get_secret_bytes(slot)?;
    if let Some(bytes) = &raw {
        let prior: arkret_wire::CommitStreamHead = serde_json::from_slice(bytes.as_ref())?;
        anyhow::ensure!(
            next.stream_ref == prior.stream_ref
                && (next.stream_position > prior.stream_position
                    || (!require_advance
                        && next.stream_position == prior.stream_position
                        && next.commit_id == prior.commit_id)),
            "recovery PCR checkpoint did not advance consistently"
        );
    } else {
        anyhow::ensure!(!require_advance, "missing previous recovery checkpoint");
    }
    anyhow::ensure!(
        store
            .compare_exchange_secret_bytes_durable(
                slot,
                raw.as_ref().map(|v| v.as_ref()),
                &serde_json::to_vec(next)?
            )
            .await?,
        "recovery PCR checkpoint changed concurrently"
    );
    Ok(())
}

fn recovery_onboarding_slot(
    handoff: &crate::state::PendingAccountHandoff,
) -> anyhow::Result<String> {
    Ok(format!(
        "recovery-authority-{}",
        arkret_canonical::canonical_sha256(&(
            &handoff.request_id,
            &handoff.holder_jkt,
            &handoff.audience_id,
            &handoff.bound_principal_id
        ))?
    ))
}
pub(super) async fn issue_recovery_session_transport(
    handoff: &crate::state::PendingAccountHandoff,
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<(
    crate::transport::TransportClient,
    arkret_wire::SessionGrantRef,
    String,
    arkret_canonical::Timestamp,
    arkret_wire::EndpointAuthBundle,
)> {
    let holder = state_store.write(|store| -> anyhow::Result<_> {Ok({
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let pending_store = crate::secure_key_store::PendingLocalStore::new(
            arkret_sdk::DeviceId::new(handoff.device_id.clone())?,
        );
        crate::identity::account_auth::grant_dpop::load_or_recover_pending_device_key_with_secure_store(
            store,
            secure_store.as_ref(),
            &pending_store,
        )?
        .ok_or_else(|| anyhow::anyhow!("recovery handoff holder key is unavailable"))?
    })})?;
    if holder.jkt() != handoff.holder_jkt {
        anyhow::bail!("account handoff holder key changed before recovery grant issuance");
    }
    let handoff_grant = crate::identity::account_auth::load_account_handoff_grant(handoff)?
        .ok_or_else(|| anyhow::anyhow!("account handoff credential is unavailable"))?;
    let account_base = crate::identity::session_refresh::sdk_base_url_from_gate_account_base_url(
        &handoff.gate_account_base_url,
    )?;
    let account_http = crate::identity::session_refresh::station_client_builder(
        &handoff.station_url,
        account_base,
    )?
    .allow_insecure_localhost()
    .auth(arkret_sdk::http_client::Auth::Dpop(
        holder.sdk_account_handoff_auth(handoff_grant),
    ))
    .build()?;
    let principal_id = handoff
        .bound_principal_id
        .as_ref()
        .context("bound recovery handoff has no principal")?;
    // Handoff issuance consumes the interactive credential. Retain its exact
    // authenticated onboarding prefix for loss/replay of the issuer response.
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let key = recovery_onboarding_slot(handoff)?;
    let snapshot: arkret_sdk::AccountOnboardingState =
        if let Some(data) = secure.get_secret_bytes(&key)? {
            serde_json::from_slice(data.as_ref())?
        } else {
            account_http.auth_account_onboarding_state().await?
        };
    snapshot.validate()?;
    anyhow::ensure!(
        snapshot.handoff_request_id.as_str() == handoff.request_id
            && handoff.account_subject.as_ref() == Some(&snapshot.account_subject)
            && matches!(&snapshot.binding,arkret_sdk::AccountHandoffBinding::Bound{principal_id:id,did,principal_control_realm_id}
        if id==principal_id && Some(did)==handoff.bound_principal_did.as_ref() && Some(principal_control_realm_id)==handoff.bound_pcr.as_ref()),
        "AA onboarding snapshot changed the recovery binding"
    );
    secure
        .store_secret_bytes_durable(&key, &serde_json::to_vec(&snapshot)?)
        .await?;
    let bundle = snapshot
        .current_endpoint_auth_bundle
        .context("AA onboarding has no authenticated endpoint history")?;
    let request = arkret_sdk::SessionGrantRequestBody::Recovery(
        arkret_sdk::RecoverySessionGrantRequestBody {
            credential_class: arkret_sdk::SessionGrantCredentialClass::RecoverySession,
            request_id: arkret_sdk::RequestId::new(handoff.request_id.clone())?,
            principal_id: principal_id.clone(),
            device_id: arkret_sdk::DeviceId::new(handoff.device_id.clone())?,
            audience_id: handoff.audience_id.clone(),
        },
    );
    request.validate()?;
    let outcome = account_http.auth_issue_session_grant(&request).await?;
    let expected_session_public_key = holder.canonical_session_public_jwk()?;
    // SessionGrant responses carry a lexicographically sorted operation set.
    let mut expected_granted_scope =
        arkret_sdk::RECOVERY_SESSION_GRANT_OPERATIONS.map(str::to_owned);
    expected_granted_scope.sort_unstable();
    if outcome.account_id.principal_id != *principal_id
        || outcome.account_id.station_id != handoff.audience_id
        || outcome.device_id.as_ref().map(arkret_sdk::DeviceId::as_str)
            != Some(handoff.device_id.as_str())
        || outcome.audience_id != handoff.audience_id
        || outcome.session_public_key != expected_session_public_key
        || outcome.expires_at > handoff.expires_at
        || outcome.granted_scope.as_slice() != expected_granted_scope.as_slice()
    {
        anyhow::bail!("recovery SessionGrant outcome changed its frozen authority binding");
    }
    let grant_ref = arkret_wire::SessionGrantRef::new(
        outcome.issuer_id.clone(),
        outcome.session_grant_id.clone(),
    );
    let jkt = holder.jkt().to_owned();
    let api = crate::transport::TransportClient::unauthenticated(&handoff.station_url)?
        .with_session_grant_dpop(outcome.session_grant.as_str().to_owned(), holder)?;
    Ok((api, grant_ref, jkt, outcome.expires_at, bundle))
}
pub(super) async fn activate_recovery_replacement_signer(
    handoff: &crate::state::PendingAccountHandoff,
) -> anyhow::Result<()> {
    let principal_id = handoff
        .bound_principal_id
        .as_ref()
        .context("bound recovery handoff has no principal")?;
    let authority = arkret_sdk::AccountId::new(principal_id.clone(), handoff.audience_id.clone());
    let device_id = arkret_sdk::DeviceId::new(handoff.device_id.clone())?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let user_store = crate::secure_key_store::UserLocalStore::new(authority, device_id.clone())?;
    // A partial grant promotion can already have installed the accepted key.
    // Recovery records still belong to the original pending namespace.
    let pending_store = crate::secure_key_store::PendingLocalStore::new(device_id.clone());
    pending_store.activate();
    let signing_seed = match user_store.load_signing_seed(secure_store.as_ref())? {
        Some(material) => {
            // Cleanup may have consumed pending keys before its last write
            // failed. Restore the same accepted holder, never generate one.
            pending_store
                .restore_from_user_durable(secure_store.as_ref(), &user_store)
                .await?;
            material
        }
        None => {
            // This is the explicit RecoverWithPolicy branch. The old accepted
            // signer is proved absent and the recovery transaction will
            // authorize this fresh replacement key before it becomes active.
            pending_store
                .create_fresh_signing_seed_durable(secure_store.as_ref())
                .await?
        }
    };
    crate::event_signer::activate_device_signer_from_seed_for_device(
        signing_seed.seed,
        Some(secure_store.as_ref()),
        Some(device_id.as_str()),
    )?;
    Ok(())
}
pub(super) async fn issue_recovery_completion_grant(
    handoff: &crate::state::PendingAccountHandoff,
    transaction_id: &arkret_sdk::TransactionId,
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<CompletedIdentityCreation> {
    let holder = state_store.write(|store| -> anyhow::Result<_> {Ok({
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let pending_store = crate::secure_key_store::PendingLocalStore::new(
            arkret_sdk::DeviceId::new(handoff.device_id.clone())?,
        );
        crate::identity::account_auth::grant_dpop::load_or_recover_pending_device_key_with_secure_store(
            store,
            secure_store.as_ref(),
            &pending_store,
        )?
        .ok_or_else(|| anyhow::anyhow!("recovery handoff holder key is unavailable"))?
    })})?;
    if handoff.holder_jkt != holder.jkt() {
        anyhow::bail!("account handoff holder key changed during recovery");
    }
    let account_handoff_grant = crate::identity::account_auth::load_account_handoff_grant(handoff)?
        .ok_or_else(|| anyhow::anyhow!("account handoff credential is unavailable"))?;
    let handoff_digest = arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(
        account_handoff_grant.as_bytes(),
    ))?;
    let authority =
        crate::identity::account_auth::AuthorityResolver::discover(&handoff.station_url).await?;
    let account_base = crate::identity::session_refresh::sdk_base_url_from_gate_account_base_url(
        &authority.gate_account_base_url,
    )?;
    let account_http = crate::identity::session_refresh::station_client_builder(
        &handoff.station_url,
        account_base,
    )?
    .allow_insecure_localhost()
    .auth(arkret_sdk::http_client::Auth::Dpop(
        holder.sdk_account_handoff_auth(account_handoff_grant),
    ))
    .build()?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let workflow = crate::fresh_device_recovery::FreshDeviceRecovery::new(
        crate::security_transaction::security_transaction_engine(
            account_http.clone(),
            secure_store,
        ),
    );
    let initial_session = arkret_sdk::InitialSessionGrantIntent {
        device_id: arkret_sdk::DeviceId::new(handoff.device_id.clone())?,
        session_public_key: holder.canonical_session_public_jwk()?,
        audience_id: handoff.audience_id.clone(),
    };
    initial_session.validate()?;
    let receipt = workflow.receipt_for_completion(transaction_id).await?;
    let signer = crate::event_signer::active_signer()
        .context("replacement identity signer is unavailable")?;
    anyhow::ensure!(
        signer.device_id() == Some(receipt.new_device_id.as_str())
            && signer
                .public_key_multibase()
                .map(|key| format!("did:key:{key}"))
                == receipt.recovery_unit.events[1]
                    .event
                    .payload
                    .get("device_public_key_did")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
        "fresh completion must be signed by the exact replacement identity key"
    );
    let now =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    anyhow::ensure!(
        now < handoff.expires_at,
        "fresh AccountHandoff is required for completion"
    );
    let mut proof = arkret_wire::AcceptedDeviceIssuePossessionProof {
        context: arkret_wire::AcceptedDevicePossessionProofContext::V1,
        purpose: arkret_wire::AcceptedDeviceIssuePossessionPurpose::RecoveryCompletionGrantIssue,
        request_id: arkret_sdk::RequestId::new(format!(
            "ak:request:{}",
            crate::operation::uuid_v7()
        ))?,
        account_subject: handoff
            .account_subject
            .clone()
            .context("fresh AccountHandoff omits account subject")?,
        account_handoff_grant_digest: handoff_digest,
        account_id: receipt.account_id.clone(),
        device_id: receipt.new_device_id.clone(),
        audience_id: initial_session.audience_id.clone(),
        holder_jkt: holder.jkt().to_owned(),
        session_intent_digest:
            arkret_models_identity::RecoveryCompletionGrantRequestBody::session_intent_digest(
                &receipt.transaction_id,
                &receipt.receipt_digest()?,
                &initial_session,
            )?,
        issued_at: now,
        expires_at: (now
            + jiff::SignedDuration::from_millis(
                arkret_wire::ProtocolTimeToleranceScenario::AcceptedDevicePossession
                    .rule()
                    .max_lifetime_ms
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing registered possession proof lifetime")
                    })?,
            ))
        .min(handoff.expires_at),
        verification_method: receipt.signature_proof.verification_method.clone(),
        signature: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode([0; 64]))
            .map_err(anyhow::Error::msg)?,
    };
    proof.signature = arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
        signer.sign_raw(&proof.canonical_signing_bytes()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    let request = workflow
        .build_completion_grant_issuance(transaction_id, initial_session.clone(), proof.clone())
        .await?;
    let receipt_digest = receipt.receipt_digest()?;
    let fresh_request = arkret_models_identity::RecoveryCompletionGrantRequestBody::new(
        receipt.transaction_id,
        receipt_digest,
        initial_session.clone(),
        proof,
    )?;
    let outcome = match account_http.issue_recovery_completion_grant(&request).await {
        Ok(outcome) => outcome,
        Err(arkret_sdk::http_client::Error::Api { status, error, .. })
            if status == 401
                && error.status == 401
                && error.code() == arkret_wire::ErrorCode::UNAUTHENTICATED
                && error.problem_type == "https://arkret.org/problems/unauthenticated"
                && error
                    .extensions
                    .get("reason_code")
                    .and_then(serde_json::Value::as_str)
                    == Some(arkret_wire::ReasonCode::PROOF_INVALID) =>
        {
            let renewed = workflow
                .renew_completion_after_issuer_expiry(&request, &fresh_request, status, &error)
                .await?;
            account_http
                .issue_recovery_completion_grant(&renewed)
                .await?
        }
        Err(error) => return Err(error.into()),
    };
    let issued_session = outcome.issued_session;
    let session = garth::SessionGrantState::from_initial_registration_outcome(
        &initial_session,
        issued_session,
        arkret_canonical::Timestamp::now(),
    )?;
    let principal_id = handoff
        .bound_principal_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("account handoff omits its bound principal"))?;
    let principal_did = handoff
        .bound_principal_did
        .clone()
        .ok_or_else(|| anyhow::anyhow!("account handoff omits its bound principal DID"))?;
    if session.account_id.principal_id != principal_id
        || session.account_id.station_id != handoff.audience_id
    {
        anyhow::bail!("recovery session grant AccountId does not match the account handoff");
    }
    let persisted = crate::state::PersistedSessionGrant {
        session_grant: session.session_grant.clone(),
        session_private_key_pem: holder.session_signing_key_pkcs8_pem()?.to_string(),
        grant_ref: session.grant_ref.clone(),
        pending_refresh: session.pending_refresh.clone(),
        audience_id: session.audience_id.clone(),
        granted_scope: session.granted_scope.clone(),
        account_id: session.account_id.clone(),
        device_id: arkret_sdk::DeviceId::new(handoff.device_id.clone())?,
        station_url: url::Url::parse(&handoff.station_url)?,
        grant_expires_at: Some(session.expires_at),
        stored_at: arkret_canonical::Timestamp::now(),
    };
    let dpop_record = crate::identity::account_auth::grant_dpop::dpop_device_key_record_from_seed(
        holder.seed_b64().as_str(),
    )?;
    let account = resolve_handoff_active_account(
        handoff,
        &principal_did,
        persisted.device_id.clone(),
        state_store.clone(),
        Some((persisted.session_grant.as_str().to_owned(), holder.clone())),
    )
    .await?;
    {
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let prepared_keys = crate::views::login::prepare_completed_login_dpop_key(
            secure_store.as_ref(),
            &account,
            &handoff.device_id,
            &dpop_record,
        )
        .await
        .map_err(anyhow::Error::msg)?;
        let account_store = crate::secure_key_store::UserLocalStore::new(
            account.authority.clone(),
            account.device_id.clone(),
        )?;
        crate::state::store_session_grant_in_user_secure_store_durable(
            &account_store,
            secure_store.as_ref(),
            &persisted,
        )
        .await?;
        state_store
            .write(|store| {
                crate::views::login::commit_completed_login_dpop_key(
                    store,
                    secure_store.as_ref(),
                    &account,
                    &dpop_record,
                    prepared_keys,
                )
            })
            .map_err(anyhow::Error::msg)?;
    }
    crate::secure_key_store::default_secure_key_store("inkson")
        .delete_secret_durable(&recovery_onboarding_slot(handoff)?)
        .await?;
    crate::secure_key_store::default_secure_key_store("inkson")
        .delete_secret_durable(&recovery_checkpoint_slot(handoff)?)
        .await?;
    Ok(CompletedIdentityCreation {
        account,
        persisted_grant: persisted,
        dpop_device_key: dpop_record,
        origin: crate::identity::account_auth::transition::OnboardingCompletionOrigin::RecoveryCompletion,
        initial_mls_backup_id: None,
    })
}
pub(super) struct RestoredAcceptedAccountRuntime {
    pub(super) persisted_grant: crate::state::PersistedSessionGrant,
    pub(super) dpop_device_key: crate::state::DpopDeviceKeyRecord,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResumeTerminalKind {
    HydrationFailed,
    RetryableFailure,
    ReauthRequired,
    StrandedIdentity,
    Contradiction,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResumeTerminal {
    pub(super) kind: ResumeTerminalKind,
    pub(super) reason: String,
    pub(super) inventory: Vec<String>,
}
pub(super) enum IdentityCreationCommandOutcome {
    Completed(Box<CompletedIdentityCreation>),
    Terminal(ResumeTerminal),
}
pub(super) struct BoundCompletionResumeInventory {
    pub(super) facts: garth::BoundCompletionResumeFacts,
    pub(super) read_errors: Vec<String>,
}
impl BoundCompletionResumeInventory {
    pub(super) fn checklist(&self) -> Vec<String> {
        use garth::BoundCompletionMaterialState as State;
        fn line(label: &str, state: State) -> String {
            let value = match state {
                State::Present => "present",
                State::Absent => "absent",
                State::ReadError => "read error",
                State::NotRequired => "not required",
            };
            format!("{label}: {value}")
        }
        vec![
            line("Accepted device id", self.facts.device_id),
            line("Accepted device signer", self.facts.signing_seed),
            line("Grant-binding key", self.facts.grant_binding_key),
            line("Session grant", self.facts.session_grant),
            line("Recovery policy", self.facts.recovery_policy),
            line("Recovery evidence", self.facts.recovery_evidence),
            line("Device HPKE private key", self.facts.hpke_private_key),
        ]
    }
}
pub(super) fn observe_resume_material<T, E: std::fmt::Display>(
    label: &str,
    result: Result<Option<T>, E>,
    read_errors: &mut Vec<String>,
) -> (garth::BoundCompletionMaterialState, Option<T>) {
    match result {
        Ok(Some(value)) => (garth::BoundCompletionMaterialState::Present, Some(value)),
        Ok(None) => (garth::BoundCompletionMaterialState::Absent, None),
        Err(error) => {
            read_errors.push(format!("{label}: {error}"));
            (garth::BoundCompletionMaterialState::ReadError, None)
        }
    }
}
pub(super) fn accepted_account_session_client(
    account: &crate::config::ActiveAccountContext,
    expected_holder_jkt: &str,
    grant: &crate::state::PersistedSessionGrant,
    dpop: &crate::identity::account_auth::grant_dpop::DpopHandle,
) -> anyhow::Result<crate::transport::TransportClient> {
    if !crate::identity::session_refresh::grant_matches_station(grant, account.server_url.as_str())
        || !crate::identity::session_refresh::grant_matches_principal_did(grant, account.did())
        || grant.device_id != account.device_id
        || grant.audience_id != account.authority.station_id
    {
        anyhow::bail!("session grant does not belong to the accepted onboarding account");
    }
    if crate::identity::session_refresh::grant_is_dead(grant) {
        anyhow::bail!("session grant is no longer live");
    }
    if dpop.jkt() != expected_holder_jkt {
        anyhow::bail!("grant-binding key does not match the accepted account handoff");
    }
    crate::transport::TransportClient::new(
        account.server_url.as_str(),
        crate::transport::RequestContext::new(grant.session_grant.as_str().to_owned()),
    )?
    .with_dpop_device(dpop.clone())
}
pub(super) fn accepted_account_session_client_from_secure_store(
    account: &crate::config::ActiveAccountContext,
    expected_holder_jkt: &str,
    grant: &crate::state::PersistedSessionGrant,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<crate::transport::TransportClient> {
    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )?;
    let dpop = crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
        &user_store,
        secure_store,
    )?
    .context("accepted onboarding account has no durable grant-binding key")?;
    accepted_account_session_client(account, expected_holder_jkt, grant, &dpop)
}
pub(super) async fn collect_bound_completion_resume_inventory(
    handoff: &crate::state::PendingAccountHandoff,
    checkpoint: &crate::state::PendingPrincipalRegistration,
    account: &crate::config::ActiveAccountContext,
    state_store: crate::presentation::SharedStateStore,
) -> BoundCompletionResumeInventory {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let mut read_errors = Vec::new();
    let user_store = match crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    ) {
        Ok(store) => Some(store),
        Err(error) => {
            read_errors.push(format!("account secure scope: {error}"));
            None
        }
    };
    let (device_id_state, stored_device_id) = observe_resume_material(
        "device id",
        user_store.as_ref().map_or_else(
            || {
                Err(crate::secure_key_store::SecureKeyStoreError::Backend(
                    "account secure scope is unavailable".to_owned(),
                ))
            },
            |store| store.load_device_id(secure_store.as_ref()),
        ),
        &mut read_errors,
    );
    let (signing_seed_state, _) = observe_resume_material(
        "accepted device signer",
        user_store.as_ref().map_or_else(
            || {
                Err(crate::secure_key_store::SecureKeyStoreError::Backend(
                    "account secure scope is unavailable".to_owned(),
                ))
            },
            |store| store.load_signing_seed(secure_store.as_ref()),
        ),
        &mut read_errors,
    );
    let (grant_binding_state, grant_binding) = observe_resume_material(
        "grant-binding key",
        user_store.as_ref().map_or_else(
            || {
                Err(
                    crate::identity::account_auth::grant_dpop::AuthDpopError::SecureStore(
                        "account secure scope is unavailable".to_owned(),
                    ),
                )
            },
            |store| {
                crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
                    store,
                    secure_store.as_ref(),
                )
            },
        ),
        &mut read_errors,
    );
    let (session_grant_state, session_grant) = observe_resume_material(
        "session grant",
        user_store.as_ref().map_or_else(
            || {
                Err(crate::secure_key_store::SecureKeyStoreError::Backend(
                    "account secure scope is unavailable".to_owned(),
                ))
            },
            |store| {
                crate::state::load_session_grant_from_user_secure_store(
                    store,
                    secure_store.as_ref(),
                )
            },
        ),
        &mut read_errors,
    );
    let (hpke_state, _) = observe_resume_material(
        "device HPKE private key",
        crate::mls::runtime::load_device_hpke_private_key(
            secure_store.as_ref(),
            &account.authority,
            &account.device_id,
        ),
        &mut read_errors,
    );
    let recovery_evidence = state_store.read(|store| store.recovery_material_evidence());
    let recovery_evidence_state = if recovery_evidence.is_some() {
        garth::BoundCompletionMaterialState::Present
    } else {
        garth::BoundCompletionMaterialState::Absent
    };
    let recovery_policy_state = if signing_seed_state == garth::BoundCompletionMaterialState::Absent
    {
        let client = match (session_grant.as_ref(), grant_binding.as_ref()) {
            (Some(grant), Some(dpop)) => {
                accepted_account_session_client(account, &handoff.holder_jkt, grant, dpop)
            }
            (None, _) => Err(anyhow::anyhow!(
                "active recovery policy read requires an accepted account session grant"
            )),
            (_, None) => Err(anyhow::anyhow!(
                "active recovery policy read requires the accepted grant-binding key"
            )),
        };
        match client {
            Ok(api) => {
                observe_resume_material(
                    "active recovery policy",
                    crate::recovery_flow::fetch_active_recovery_policy(&api).await,
                    &mut read_errors,
                )
                .0
            }
            Err(error) => {
                read_errors.push(format!("active recovery policy client: {error}"));
                garth::BoundCompletionMaterialState::ReadError
            }
        }
    } else {
        garth::BoundCompletionMaterialState::NotRequired
    };
    let authority_matches = arkret_sdk::project_did_to_core_id(&checkpoint.did)
        .is_ok_and(|principal_id| principal_id == account.authority.principal_id)
        && handoff.audience_id == account.authority.station_id
        && handoff.bound_principal_id.as_ref() == Some(&account.authority.principal_id)
        && handoff.bound_principal_did.as_ref() == Some(&checkpoint.did);
    let device_slot_matches = stored_device_id
        .as_ref()
        .is_none_or(|device_id| device_id == &account.device_id);
    let grant_matches_account = session_grant.as_ref().is_some_and(|grant| {
        crate::identity::session_refresh::grant_matches_station(grant, account.server_url.as_str())
            && crate::identity::session_refresh::grant_matches_principal_did(grant, account.did())
            && grant.device_id == account.device_id
            && grant.audience_id == account.authority.station_id
    });
    let grant_is_live = session_grant
        .as_ref()
        .is_some_and(|grant| !crate::identity::session_refresh::grant_is_dead(grant));
    let grant_binding_matches_handoff = grant_binding
        .as_ref()
        .is_some_and(|binding| binding.jkt() == handoff.holder_jkt);
    let handoff_state = if handoff.expires_at <= arkret_canonical::Timestamp::now() {
        garth::BoundCompletionHandoffState::MissingOrExpired
    } else {
        garth::BoundCompletionHandoffState::ActiveBound
    };
    let checkpoint_stage = match checkpoint.stage {
        crate::state::PendingPrincipalRegistrationStage::RecoveryMaterialComplete => {
            garth::BoundCompletionCheckpointStage::RecoveryMaterialComplete
        }
        _ => garth::BoundCompletionCheckpointStage::Accepted,
    };
    BoundCompletionResumeInventory {
        facts: garth::BoundCompletionResumeFacts {
            handoff: handoff_state,
            checkpoint_stage,
            recovery_policy: recovery_policy_state,
            device_id: device_id_state,
            signing_seed: signing_seed_state,
            grant_binding_key: grant_binding_state,
            session_grant: session_grant_state,
            recovery_evidence: recovery_evidence_state,
            hpke_private_key: hpke_state,
            authority_matches,
            device_slot_matches,
            grant_matches_account,
            grant_is_live,
            grant_binding_matches_handoff,
        },
        read_errors,
    }
}
#[derive(Debug)]
pub(super) enum AcceptedSessionReissueError {
    Retryable(anyhow::Error),
    ReauthRequired(anyhow::Error),
    Contradiction(anyhow::Error),
}
pub(super) fn load_bound_handoff_holder_key(
    handoff: &crate::state::PendingAccountHandoff,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    state_store: crate::presentation::SharedStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> Result<crate::identity::account_auth::grant_dpop::DpopHandle, AcceptedSessionReissueError> {
    let pending_device = arkret_sdk::DeviceId::new(handoff.device_id.clone()).map_err(|error| {
        AcceptedSessionReissueError::Contradiction(
            anyhow::anyhow!(error)
                .context("the accepted account handoff contains an invalid device id"),
        )
    })?;
    let pending_store = crate::secure_key_store::PendingLocalStore::new(pending_device);
    let pending =
        state_store.write(|store|crate::identity::account_auth::grant_dpop::load_or_recover_pending_device_key_with_secure_store(
            store,
            secure_store,
            &pending_store,
        ))
        .map_err(|error| {
            AcceptedSessionReissueError::Retryable(
                anyhow::anyhow!(error).context("read the retained account handoff holder key"),
            )
        })?;
    let holder = match pending {
        Some(holder) => holder,
        None => {
            let user_store =
                crate::secure_key_store::UserLocalStore::new(authority.clone(), device_id.clone())
                    .map_err(|error| {
                        AcceptedSessionReissueError::Contradiction(
                            anyhow::anyhow!(error)
                                .context("open the accepted account secure scope"),
                        )
                    })?;
            let stored_device = user_store
                .load_device_id(secure_store)
                .map_err(|error| {
                    AcceptedSessionReissueError::Retryable(
                        anyhow::anyhow!(error).context("read the accepted account device id"),
                    )
                })?
                .ok_or_else(|| {
                    AcceptedSessionReissueError::ReauthRequired(anyhow::anyhow!(
                        "accepted account device id is unavailable"
                    ))
                })?;
            if stored_device != *device_id {
                return Err(AcceptedSessionReissueError::Contradiction(anyhow::anyhow!(
                    "accepted account secure scope belongs to another device"
                )));
            }
            crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
                &user_store,
                secure_store,
            )
            .map_err(|error| {
                AcceptedSessionReissueError::Retryable(
                    anyhow::anyhow!(error).context("read the accepted account holder key"),
                )
            })?
            .ok_or_else(|| {
                AcceptedSessionReissueError::ReauthRequired(anyhow::anyhow!(
                    "account handoff holder key is unavailable"
                ))
            })?
        }
    };
    if holder.jkt() != handoff.holder_jkt {
        return Err(AcceptedSessionReissueError::ReauthRequired(
            anyhow::anyhow!("account handoff holder key does not match the active handoff")
                .context("the retained holder cannot authorize this account handoff"),
        ));
    }
    Ok(holder)
}
pub(super) async fn reissue_accepted_onboarding_session(
    handoff: &crate::state::PendingAccountHandoff,
    account: &crate::config::ActiveAccountContext,
    state_store: crate::presentation::SharedStateStore,
) -> Result<CompletedIdentityCreation, AcceptedSessionReissueError> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let holder = load_bound_handoff_holder_key(
        handoff,
        &account.authority,
        &account.device_id,
        state_store.clone(),
        secure_store.as_ref(),
    )?;
    let handoff_grant = crate::identity::account_auth::load_account_handoff_grant(handoff)
        .map_err(|error| {
            AcceptedSessionReissueError::Retryable(
                anyhow::anyhow!(error).context("read the account handoff credential"),
            )
        })?
        .ok_or_else(|| {
            AcceptedSessionReissueError::ReauthRequired(anyhow::anyhow!(
                "account handoff credential is unavailable for session reissue"
            ))
        })?;
    let authority =
        crate::identity::account_auth::AuthorityResolver::discover(&handoff.station_url)
            .await
            .map_err(|error| {
                AcceptedSessionReissueError::Retryable(
                    anyhow::anyhow!(error).context("discover the Account Authority route"),
                )
            })?;
    let account_base = crate::identity::session_refresh::sdk_base_url_from_gate_account_base_url(
        &authority.gate_account_base_url,
    )
    .map_err(|error| AcceptedSessionReissueError::Contradiction(anyhow::anyhow!(error)))?;
    let mut correlation =
        crate::identity::account_auth::transition::LoginCorrelation::for_handoff(handoff)
            .with_principal_id(account.principal_id().clone())
            .with_device_id(account.device_id.as_str());
    let issued = crate::views::login::issue_bound_handoff_session(
        &handoff.station_url,
        &account_base,
        handoff,
        &handoff_grant,
        account.authority.principal_id.clone(),
        account.did().clone(),
        account.device_id.clone(),
        &holder,
        &mut correlation,
    )
    .await
    .map_err(|error| match error {
        crate::views::login::ReturningSessionExchangeError::Retryable(message) => {
            AcceptedSessionReissueError::Retryable(anyhow::anyhow!(message))
        }
        crate::views::login::ReturningSessionExchangeError::DeviceSetupRequired(message)
        | crate::views::login::ReturningSessionExchangeError::Blocked(_, message)
        | crate::views::login::ReturningSessionExchangeError::Fatal(message) => {
            AcceptedSessionReissueError::Contradiction(anyhow::anyhow!(message))
        }
    })?;
    if issued.account.did() != account.did()
        || issued.account.authority != account.authority
        || issued.account.device_id != account.device_id
    {
        return Err(AcceptedSessionReissueError::Contradiction(anyhow::anyhow!(
            "reissued onboarding session resolved a different account or device"
        )));
    }
    let prepared_keys = crate::views::login::prepare_completed_login_dpop_key(
        secure_store.as_ref(),
        account,
        &handoff.device_id,
        &issued.dpop_device_key,
    )
    .await
    .map_err(|error| {
        AcceptedSessionReissueError::Contradiction(
            anyhow::Error::msg(error).context("prepare the accepted account DPoP key"),
        )
    })?;
    let account_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .map_err(|error| AcceptedSessionReissueError::Contradiction(anyhow::anyhow!(error)))?;
    crate::state::store_session_grant_in_user_secure_store_durable(
        &account_store,
        secure_store.as_ref(),
        &issued.session_grant,
    )
    .await
    .map_err(|error| AcceptedSessionReissueError::Retryable(anyhow::anyhow!(error)))?;
    state_store
        .write(|store| {
            crate::views::login::commit_completed_login_dpop_key(
                store,
                secure_store.as_ref(),
                account,
                &issued.dpop_device_key,
                prepared_keys,
            )
        })
        .map_err(|error| {
            AcceptedSessionReissueError::Retryable(
                anyhow::Error::msg(error).context("commit the accepted account DPoP key"),
            )
        })?;
    Ok(CompletedIdentityCreation {
        account: account.clone(),
        persisted_grant: issued.session_grant,
        dpop_device_key: issued.dpop_device_key,
        origin:
            crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
        initial_mls_backup_id: None,
    })
}
pub(super) fn restore_accepted_account_runtime(
    account: &crate::config::ActiveAccountContext,
    expected_holder_jkt: &str,
) -> anyhow::Result<RestoredAcceptedAccountRuntime> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    restore_accepted_account_runtime_with_secure_store(
        account,
        expected_holder_jkt,
        secure_store.as_ref(),
    )
}
pub(super) fn restore_accepted_account_runtime_with_secure_store(
    account: &crate::config::ActiveAccountContext,
    expected_holder_jkt: &str,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<RestoredAcceptedAccountRuntime> {
    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )?;
    let stored_device = user_store
        .load_device_id(secure_store)?
        .context("accepted onboarding account has no durable device id")?;
    if stored_device != account.device_id {
        anyhow::bail!("accepted onboarding account device does not match its secure scope");
    }
    let signing_seed = user_store
        .load_signing_seed(secure_store)?
        .context("accepted onboarding account has no durable device signer")?;
    let dpop = crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
        &user_store,
        secure_store,
    )?
    .context("accepted onboarding account has no durable grant-binding key")?;
    if dpop.jkt() != expected_holder_jkt {
        anyhow::bail!("accepted onboarding grant-binding key does not match the account handoff");
    }
    let dpop_device_key =
        crate::identity::account_auth::grant_dpop::dpop_device_key_record_from_seed(
            dpop.seed_b64().as_str(),
        )?;
    let grant = crate::identity::session_refresh::load_account_session_grant_with_secure_store(
        account,
        secure_store,
    )?;
    // Publish the exact accepted scope only after every durable component has
    // been validated. A failed restore must not leave another account's signer
    // or a half-valid onboarding scope active.
    user_store.activate();
    if let Err(error) = crate::event_signer::activate_device_signer_from_seed_for_device(
        signing_seed.seed,
        Some(secure_store),
        Some(account.device_id.as_str()),
    )
    .and_then(|_| {
        crate::event_signer::bind_active_signer_principal_device_id(
            account.did(),
            account.device_id.as_str(),
        )
        .map(|_| ())
    }) {
        crate::event_signer::clear_active_device_signer();
        return Err(error);
    }
    Ok(RestoredAcceptedAccountRuntime {
        persisted_grant: grant,
        dpop_device_key,
    })
}

#[cfg(test)]
mod recovery_checkpoint_tests {
    use super::*;

    #[tokio::test]
    async fn recovery_pcr_checkpoint_survives_retry_and_requires_progress_on_refresh() {
        let store = crate::secure_key_store::MemorySecureKeyStore::default();
        let slot = "recovery-checkpoint";
        let head = arkret_wire::CommitStreamHead {
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: crate::test_support::realm_id(
                    "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
                ),
            },
            stream_position: 7,
            commit_id: arkret_sdk::StreamCommitId::from_digest([21; 32]),
        };
        record_recovery_head(&store, slot, &head, false)
            .await
            .unwrap();
        let mut loaded = read_recovery_head(&store, slot).unwrap().unwrap();
        record_recovery_head(&store, slot, &loaded, false)
            .await
            .unwrap();
        assert!(
            record_recovery_head(&store, slot, &loaded, true)
                .await
                .is_err()
        );
        loaded.commit_id = arkret_sdk::StreamCommitId::from_digest([22; 32]);
        assert!(
            record_recovery_head(&store, slot, &loaded, false)
                .await
                .is_err()
        );
        loaded.stream_position += 1;
        record_recovery_head(&store, slot, &loaded, true)
            .await
            .unwrap();
        assert!(
            record_recovery_head(&store, slot, &head, false)
                .await
                .is_err()
        );
        let mut other = loaded.clone();
        other.stream_position += 1;
        other.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: crate::test_support::realm_id(
                "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
            ),
        };
        assert!(
            record_recovery_head(&store, slot, &other, false)
                .await
                .is_err()
        );
        assert_eq!(read_recovery_head(&store, slot).unwrap().unwrap(), loaded);
    }
}
