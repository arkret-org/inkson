//! PCR-policy fresh-device recovery.
//!
//! Recovery is deliberately a closed two-event unit. The accepted recovery
//! policy authorizes the unit, while the replacement device signs both
//! `ak.device.reanchor` and `ak.device.authorize` with its identity key.

use arkret_models_crypto::{
    RecoveryAuthorityKind, RecoveryProofKind, RecoveryReceipt, RecoveryUnit,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    DeviceReanchorPayload, device_authorize_payload_digest,
};
use arkret_sdk::{
    RecoveryTransactionCreateRequestBody, SecurityTransaction, SecurityTransactionCreateRequestBody,
};
use arkret_wire::{Hash, NonEmptyString, ReceiptId, StreamRef, TransactionId};

fn non_empty(value: String) -> anyhow::Result<NonEmptyString> {
    NonEmptyString::new(value).map_err(anyhow::Error::msg)
}

pub(crate) struct PreparedPcrPolicyRecovery {
    pub security_transaction_create_request_body: RecoveryTransactionCreateRequestBody,
    pub publication_context: arkret_sdk::ProducerVerificationContext,
}

pub(crate) struct CompletedFreshDeviceRecovery {
    pub transaction_id: TransactionId,
    pub readiness: crate::fresh_device_recovery::RecoveryReadinessEvidence,
    pub standard_grant_installed: bool,
    pub pending: crate::security_transaction::PendingFreshDeviceRecovery,
}

/// A pre-upgrade saved receipt may predate the local checkpoint. Its two
/// event scopes must still agree with the independent AA pin.
pub(crate) struct RecoveryPcr<'a> {
    pub realm: &'a arkret_sdk::RealmId,
    pub head: Option<&'a arkret_wire::CommitStreamHead>,
}

impl RecoveryPcr<'_> {
    fn check_receipt(&self, receipt: &RecoveryReceipt) -> anyhow::Result<()> {
        let unit = &receipt.recovery_unit;
        anyhow::ensure!(
            unit.events.iter().all(|e| e.event.realm_id().as_ref() == Some(self.realm))
            && self.head.is_none_or(|head| {
                matches!(&head.stream_ref, StreamRef::Realm { realm_id } if realm_id == self.realm)
                && unit.predecessor_ref == head.commit_id
            }),
            "pending recovery receipt conflicts with the bound Account PCR or frozen predecessor"
        );
        Ok(())
    }
}

fn completed_recovery(
    transaction: &SecurityTransaction,
) -> anyhow::Result<CompletedFreshDeviceRecovery> {
    transaction.validate_structural()?;
    anyhow::ensure!(
        crate::fresh_device_recovery::transaction_is_completed(transaction),
        "recovery transaction is not completed"
    );
    let SecurityTransaction::Recovery(completed) = transaction;
    let receipt = &completed.recovery_receipt;
    Ok(CompletedFreshDeviceRecovery {
        transaction_id: transaction.transaction_id().clone(),
        readiness: crate::fresh_device_recovery::RecoveryReadinessEvidence {
            transaction_id: transaction.transaction_id().clone(),
            terminal_receipt_id: receipt.receipt_id.clone(),
            authorization_event_id: receipt.recovery_unit.events[1].event.event_id.clone(),
        },
        standard_grant_installed: false,
        pending: crate::security_transaction::PendingFreshDeviceRecovery::capture(
            transaction.transaction_id(),
        )?,
    })
}

/// A durable completed transaction proves the identity replacement only.
/// Resume grant issuance directly; its consumed recovery session is not a
/// credential for the replacement Device's separate content recovery.
pub(crate) async fn load_completed_pending_pcr_policy_recovery(
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    pcr: &RecoveryPcr<'_>,
) -> anyhow::Result<Option<CompletedFreshDeviceRecovery>> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let Some(transaction_id) =
        crate::security_transaction::pending_fresh_device_recovery(secure_store.as_ref()).await?
    else {
        return Ok(None);
    };
    let store = crate::security_transaction::InksonSecurityTransactionStore::new(secure_store);
    let Some(local) =
        garth::SecurityTransactionStore::load_committed(&store, &transaction_id).await?
    else {
        return Ok(None);
    };
    let Some(resource) = &local.last_observed_resource else {
        return Ok(None);
    };
    let request: SecurityTransactionCreateRequestBody =
        serde_json::from_slice(&local.canonical_create_request)?;
    let SecurityTransactionCreateRequestBody::Recovery(request) = request;
    let SecurityTransaction::Recovery(completed) = resource;
    completed.validate_for_request(&request)?;
    pcr.check_receipt(&completed.recovery_receipt)?;
    anyhow::ensure!(
        resource.account_id() == account_id
            && resource.transaction_id() == &transaction_id
            && completed.recovery_receipt.new_device_id == *device_id,
        "pending Recovery belongs to another Account/candidate"
    );
    completed_recovery(resource).map(Some)
}

/// Exact signed R, including both full EAS slots, is enough for the AA to
/// resolve response loss. This local read asserts no native acceptance.
pub(crate) async fn load_signed_pending_pcr_policy_recovery(
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    pcr: &RecoveryPcr<'_>,
) -> anyhow::Result<Option<RecoveryReceipt>> {
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let Some(id) =
        crate::security_transaction::pending_fresh_device_recovery(secure.as_ref()).await?
    else {
        return Ok(None);
    };
    let store = crate::security_transaction::InksonSecurityTransactionStore::new(secure);
    let Some(local) = garth::SecurityTransactionStore::load_committed(&store, &id).await? else {
        return Ok(None);
    };
    let request: SecurityTransactionCreateRequestBody =
        serde_json::from_slice(&local.canonical_create_request)?;
    anyhow::ensure!(
        arkret_sdk::canonical::canonical_json_bytes(&request)? == local.canonical_create_request,
        "pending create is not canonical"
    );
    let SecurityTransactionCreateRequestBody::Recovery(request) = request;
    request.validate()?;
    let receipt = request.recovery_receipt;
    anyhow::ensure!(
        receipt.transaction_id == id
            && receipt.account_id == *account_id
            && receipt.new_device_id == *device_id,
        "pending R belongs to another full Account/candidate"
    );
    pcr.check_receipt(&receipt)?;
    Ok(Some(receipt))
}

fn next_recovery_device_generation(current: u64) -> anyhow::Result<u64> {
    if current == 0 {
        anyhow::bail!("verified recovery session carries generation zero");
    }
    current
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("device generation exhausted"))
}

#[derive(Clone, Copy)]
pub(crate) enum RecoveryAuthorization<'a> {
    Submitted(
        &'a arkret_sdk::RecoverySessionProof,
        &'a arkret_sdk::RecoverySessionProofSubmitResponseBody,
    ),
    Inline(&'a arkret_models_crypto::InlineRecoveryTranscript),
}

async fn prepare_pcr_policy_recovery(
    principal_did: &arkret_sdk::Did,
    session: &arkret_sdk::RecoverySession,
    authorization: RecoveryAuthorization<'_>,
    policy: &arkret_models_crypto::RecoveryPolicySummary,
    words: &str,
) -> anyhow::Result<PreparedPcrPolicyRecovery> {
    // The successful reply authenticates the original frozen Session. A GET is
    // needed only when the outcome was lost.
    let mut verified_session = session.clone();
    if let RecoveryAuthorization::Submitted(_, outcome) = authorization {
        verified_session.state = arkret_sdk::RecoverySessionState::Verified;
        verified_session.proof_summary = Some(outcome.proof_summary.clone());
    }
    let device_signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("replacement device signer is unavailable"))?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let core = crate::recovery_flow::endpoint_policy_core(
        policy
            .policy
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("signed recovery policy required"))?,
    )?;
    let prior = garth::endpoint_auth::recovery_generation(
        secure_store.as_ref(),
        &session.account_id,
        session.current_device_generation,
        &core,
        &session.current_endpoint_auth_bundle,
        crate::clock::now_utc(),
    )
    .await?;
    let normalized = crate::recovery_crypto::normalize_recovery_key_input(words)
        .ok_or_else(|| anyhow::anyhow!("invalid recovery words"))?;
    let material = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        &normalized,
        "",
        0,
    )?;
    prepare_verified_pcr_policy_recovery(
        &prior,
        &material,
        principal_did,
        session,
        authorization,
        verified_session,
        device_signer.as_ref(),
        secure_store.as_ref(),
    )
    .await
}

async fn prepare_verified_pcr_policy_recovery(
    prior: &arkret_wire::EndpointGenerationEntry,
    material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    principal_did: &arkret_sdk::Did,
    session: &arkret_sdk::RecoverySession,
    authorization: RecoveryAuthorization<'_>,
    verified_session: arkret_sdk::RecoverySession,
    device_signer: &crate::event_signer::InksonEventSigner,
    secure_store: &(dyn crate::secure_key_store::SecureKeyStore + Send + Sync),
) -> anyhow::Result<PreparedPcrPolicyRecovery> {
    verified_session.validate_shape()?;
    if arkret_sdk::project_did_to_core_id(principal_did)?
        != verified_session.account_id.principal_id
    {
        anyhow::bail!("selected recovery principal did does not match the verified session");
    }
    if verified_session.state != arkret_sdk::RecoverySessionState::Verified
        || verified_session.identity_model != arkret_sdk::RecoveryIdentityModel::PcrPolicy
        || verified_session.recovery_session_id != session.recovery_session_id
        || verified_session.account_id != session.account_id
        || verified_session.requesting_device_id != session.requesting_device_id
        || verified_session.requesting_device_public_key_did
            != session.requesting_device_public_key_did
    {
        anyhow::bail!("recovery session is not the verified PCR-policy snapshot");
    }

    let previous_device_generation = verified_session.current_device_generation;
    let result_device_generation = next_recovery_device_generation(previous_device_generation)?;

    let scope_ref = verified_session
        .publication_authority_context
        .scope_ref
        .clone();
    let proof_summary = verified_session
        .proof_summary
        .clone()
        .ok_or_else(|| anyhow::anyhow!("verified recovery session omitted proof summary"))?;
    if proof_summary.kind != RecoveryProofKind::RecoveryUnlock {
        anyhow::bail!("recovery-word flow requires a recovery_unlock proof");
    }
    let recovery_verification_method = match authorization {
        RecoveryAuthorization::Submitted(
            arkret_sdk::RecoverySessionProof::RecoveryUnlock(unlock),
            outcome,
        ) => {
            let transcript = crate::recovery_flow::recovery_unlock_transcript(
                session,
                unlock.verification_method.clone(),
            )?;
            anyhow::ensure!(
                outcome.recovery_session_id == session.recovery_session_id
                    && proof_summary == outcome.proof_summary
                    && proof_summary.proof_digest.as_str()
                        == arkret_sdk::canonical::canonical_sha256(&transcript)?,
                "verified recovery proof digest differs from the submitted transcript"
            );
            unlock.verification_method.clone()
        }
        RecoveryAuthorization::Submitted(..) => anyhow::bail!("expected recovery_unlock proof"),
        RecoveryAuthorization::Inline(transcript) => {
            let possession = &transcript.possession;
            anyhow::ensure!(
                session.state == arkret_sdk::RecoverySessionState::Verified
                    && proof_summary == transcript.proof_summary()?
                    && possession.request_id == session.request_id
                    && possession.session_grant_ref == session.session_grant_ref
                    && possession.session_grant_cnf_jkt == session.session_grant_cnf_jkt
                    && possession.account_id == session.account_id
                    && possession.requesting_device_id == session.requesting_device_id
                    && possession.requesting_device_public_key_did
                        == session.requesting_device_public_key_did
                    && possession.trust_domain == session.trust_domain
                    && possession
                        .expected_recovery_policy_ref
                        .as_ref()
                        .is_some_and(|p| p.policy_id == session.policy_id
                            && p.policy_revision == session.policy_revision)
                    && transcript.publication_authority_context_digest
                        == session.publication_authority_context_digest
                    && transcript.device_generation
                        == next_recovery_device_generation(session.current_device_generation)?,
                "inline recovery response changed signed authority"
            );
            transcript.verification_method.clone()
        }
    };
    let recovery_rule = verified_session
        .publication_authority_context
        .authority_set_policy
        .authorization_rules
        .iter()
        .find(|rule| rule.rule_id == "recovery_unlock")
        .ok_or_else(|| anyhow::anyhow!("verified recovery method has no publication authority"))?;
    if recovery_rule.min_signature_count != 1
        || !recovery_rule
            .issuers
            .iter()
            .any(|issuer| issuer.verification_method == recovery_verification_method)
    {
        anyhow::bail!("recovery_unlock publication authority does not match the verified proof");
    }
    let expected_stream_ref = StreamRef::Realm {
        realm_id: scope_ref.require_realm_id()?.clone(),
    };
    anyhow::ensure!(
        verified_session.realm_stream_head.stream_ref == expected_stream_ref,
        "PCR predecessor stream differs from the frozen Session"
    );
    let created_at = crate::clock::now_utc_millis();
    let device_public_key_multibase = device_signer
        .public_key_multibase()
        .ok_or_else(|| anyhow::anyhow!("replacement device signer has no Ed25519 public key"))?;
    let device_public_key = format!("did:key:{device_public_key_multibase}");
    anyhow::ensure!(
        device_signer.device_id() == Some(verified_session.requesting_device_id.as_str())
            && verified_session.requesting_device_public_key_did.as_str() == device_public_key
            && crate::clock::now_utc() < verified_session.expires_at,
        "recovery session does not bind the current replacement key or is expired"
    );
    let (_, hpke_public_key) = crate::mls::runtime::load_or_create_device_hpke_keypair_durable(
        secure_store,
        &verified_session.account_id,
        &verified_session.requesting_device_id,
    )
    .await?;
    let hpke_key = crate::identity::did_key::encode_x25519_multibase(&hpke_public_key);
    let algorithms = crate::identity::principal_genesis::INKSON_DEVICE_ALGORITHMS
        .iter()
        .map(|value| non_empty((*value).to_owned()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let prior_cert = &prior.certificate;
    let active = prior
        .policy_updates
        .last()
        .map_or(&prior_cert.initial_recovery_policy, |u| &u.policy);
    anyhow::ensure!(prior_cert.account_id==verified_session.account_id && prior_cert.device_generation==previous_device_generation && active.policy_revision==verified_session.policy_revision && active.not_before<=created_at && active.expires_at.is_none_or(|expiry|created_at<expiry) && active.methods.iter().any(|m|matches!(m,arkret_sdk::RecoveryMethod::RecoveryUnlock{keys} if keys.iter().any(|k|k.verification_method==recovery_verification_method && k.public_key_multibase==material.recovery_proof_public_key_multikey && k.not_before<=created_at && created_at<k.expires_at && k.revoked_at.is_none_or(|t|created_at<t)))),"the active previous policy does not authorize this recovery key");
    anyhow::ensure!(
        verified_session
            .current_endpoint_auth_bundle
            .generation_entries
            .last()
            == Some(prior),
        "recovery prefix changed after session verification"
    );
    let cert = garth::endpoint_auth::issue_recovery_generation(
        &verified_session.current_endpoint_auth_bundle,
        garth::endpoint_auth::ReplacementAnchor {
            device_id: verified_session.requesting_device_id.clone(),
            signing_key: arkret_sdk::decode_ed25519_multibase(&device_public_key_multibase)?,
            hpke_key: hpke_public_key
                .try_into()
                .map_err(|_| anyhow::anyhow!("recovery requires a 32-byte X25519 public key"))?,
            algorithms: algorithms.iter().map(ToString::to_string).collect(),
        },
        created_at,
        arkret_wire::EndpointAuthorityMethod::RecoveryUnlock,
        recovery_verification_method,
        &material.recovery_proof_seed,
        |input| {
            device_signer
                .sign_raw(input)
                .map_err(|error| garth::Error::Protocol(error.to_string()))
        },
    )?;
    let authorize_payload = DeviceAuthorizePayload {
        account_generation_certificate: Some(cert.clone()),
        endpoint_capability_certificate: None,
        device_id: verified_session.requesting_device_id.clone(),
        device_public_key_did: arkret_wire::DidKey::new(device_public_key)
            .map_err(anyhow::Error::msg)?,
        hpke_key: non_empty(hpke_key)?,
        algorithms,
        device_key_algorithm: non_empty("Ed25519".to_owned())?,
        authorized_by: DeviceOrPrincipalRef::Principal(
            verified_session.account_id.principal_id.clone(),
        ),
        scopes: None,
        not_before: created_at,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::PcrRecovery,
        authorized_device_generation: result_device_generation,
        device_signature: None,
        recovery_session_id: Some(verified_session.recovery_session_id.clone()),
        pairing_challenge_transcript_digest: None,
        pairing_proof_context: None,
    };
    authorize_payload
        .validate_wire_constraints()
        .map_err(anyhow::Error::msg)?;
    let digest_suite = arkret_sdk::canonical::DigestSuite::Sha256;
    let reanchor_payload = exact_device_reanchor_payload(
        cert,
        &verified_session,
        previous_device_generation,
        result_device_generation,
        device_authorize_payload_digest(&serde_json::to_value(&authorize_payload)?, digest_suite)?,
    )?;

    let mut reanchor = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::DeviceReanchor>::new(
        scope_ref.clone(),
        arkret_sdk::ActorId::account(verified_session.account_id.clone()),
        reanchor_payload,
    )?
    .author_with_digest_suite(created_at, digest_suite)?;
    device_signer.sign_sdk_event_with_context_at(
        &mut reanchor,
        crate::event_signer::ProducerProofContext::for_native_unit(digest_suite),
        created_at,
    )?;
    let mut authorize =
        arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::DeviceAuthorize>::new(
            scope_ref.clone(),
            arkret_sdk::ActorId::account(verified_session.account_id.clone()),
            authorize_payload,
        )?
        .author_with_digest_suite(created_at, digest_suite)?;
    device_signer.sign_sdk_event_with_context_at(
        &mut authorize,
        crate::event_signer::ProducerProofContext::for_native_unit(digest_suite),
        created_at,
    )?;
    let reanchor = reanchor.into_event();
    let authorize = authorize.into_event();
    let recovery_unit = RecoveryUnit {
        predecessor_ref: verified_session.realm_stream_head.commit_id.clone(),
        events: [
            arkret_wire::EventAdmissionSubmission::new(reanchor),
            arkret_wire::EventAdmissionSubmission::new(authorize),
        ],
    };
    let security_transaction_create_request_body =
        crate::fresh_device_recovery::sign_recovery_create(
            &verified_session,
            TransactionId::new(format!("ak:transaction:{}", crate::operation::uuid_v7()))?,
            ReceiptId::new(format!("ak:receipt:{}", crate::operation::uuid_v7()))?,
            recovery_unit,
            identity_recovery_terminal_observation(&verified_session, &proof_summary),
            device_signer,
        )?;
    Ok(PreparedPcrPolicyRecovery {
        publication_context: device_signer.publication_context(&arkret_sdk::ActorId::account(
            verified_session.account_id.clone(),
        ))?,
        security_transaction_create_request_body,
    })
}

fn exact_device_reanchor_payload(
    cert: arkret_wire::AccountGenerationCert,
    session: &arkret_sdk::RecoverySession,
    previous_device_generation: u64,
    new_device_generation: u64,
    replacement_authorize_payload_digest: Hash,
) -> anyhow::Result<DeviceReanchorPayload> {
    let payload = DeviceReanchorPayload {
        account_generation_certificate: Some(cert),
        recovery_authority_kind: RecoveryAuthorityKind::PcrPolicy,
        recovery_policy_id: session.policy_id.clone(),
        recovery_policy_revision: session.policy_revision,
        recovery_session_id: session.recovery_session_id.clone(),
        previous_device_generation,
        new_device_generation,
        did_root_evidence_digest: None,
        replacement_authorize_payload_digest,
    };
    payload.validate()?;
    Ok(payload)
}

fn identity_recovery_terminal_observation(
    session: &arkret_sdk::RecoverySession,
    proof: &arkret_models_crypto::RecoverySessionProofSummary,
) -> crate::fresh_device_recovery::RecoveryTerminalObservation {
    crate::fresh_device_recovery::RecoveryTerminalObservation {
        policy_id: session.policy_id.clone(),
        policy_version: session.policy_revision,
        trust_domain: session.trust_domain.clone(),
        proof_summary: proof.clone(),
        // No historical object has been opened by the identity coordinator.
        backup_classes_unlocked: vec![],
        welcome_count: 0,
        welcome_realm_summary: None,
        started_at: session.created_at,
        completed_at: crate::clock::now_utc(),
    }
}

pub(crate) async fn execute_pcr_policy_recovery(
    api: &crate::transport::TransportClient,
    principal_did: &arkret_sdk::Did,
    session: &arkret_sdk::RecoverySession,
    authorization: RecoveryAuthorization<'_>,
    policy: &arkret_models_crypto::RecoveryPolicySummary,
    words: &str,
) -> anyhow::Result<CompletedFreshDeviceRecovery> {
    let prepared =
        prepare_pcr_policy_recovery(principal_did, session, authorization, policy, words).await?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    // The verified identity proof authorizes only the replacement unit. Old
    // checkpoint secrets are neither needed nor imported before the fence;
    // history uses the new Device's separately authorized per-object lane.

    let transaction_id = prepared
        .security_transaction_create_request_body
        .recovery_receipt
        .transaction_id
        .clone();
    let engine = crate::security_transaction::security_transaction_engine(
        api.sdk_http_client()?,
        secure_store.clone(),
    );
    let workflow = crate::fresh_device_recovery::FreshDeviceRecovery::new(engine);
    workflow
        .freeze_create(
            prepared.security_transaction_create_request_body.clone(),
            None,
            &prepared.publication_context,
        )
        .await?;
    crate::security_transaction::store_pending_fresh_device_recovery(
        secure_store.as_ref(),
        &transaction_id,
    )
    .await?;
    let transaction = workflow
        .create_or_resume(
            prepared.security_transaction_create_request_body,
            None,
            &prepared.publication_context,
        )
        .await?;
    completed_recovery(&transaction)
}

/// Resume the byte-identical durable request after reload or response loss.
/// Its already verified proof and exact replacement key remain binding; no
/// historical private material is imported while completing the identity unit.
pub(crate) async fn resume_pending_pcr_policy_recovery(
    api: &crate::transport::TransportClient,
    expected_account: &arkret_sdk::AccountId,
    expected_device: &arkret_sdk::DeviceId,
    pcr: &RecoveryPcr<'_>,
) -> anyhow::Result<Option<CompletedFreshDeviceRecovery>> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let Some(transaction_id) =
        crate::security_transaction::pending_fresh_device_recovery(secure_store.as_ref()).await?
    else {
        return Ok(None);
    };
    let transaction_store =
        crate::security_transaction::InksonSecurityTransactionStore::new(secure_store.clone());
    let Some(local) =
        garth::SecurityTransactionStore::load_committed(&transaction_store, &transaction_id)
            .await?
    else {
        // First intent bytes precede the active-pointer CAS. Missing bytes
        // are unresolved local state, never authority to discard or replace R.
        anyhow::bail!("pending Recovery is missing its durable signed request");
    };
    let create: SecurityTransactionCreateRequestBody =
        serde_json::from_slice(&local.canonical_create_request)?;
    let SecurityTransactionCreateRequestBody::Recovery(create) = create;
    anyhow::ensure!(
        create.recovery_receipt.account_id == *expected_account
            && create.recovery_receipt.transaction_id == transaction_id
            && create.recovery_receipt.new_device_id == *expected_device,
        "pending recovery create belongs to another account or device"
    );
    pcr.check_receipt(&create.recovery_receipt)?;
    let engine = crate::security_transaction::security_transaction_engine(
        api.sdk_http_client()?,
        secure_store.clone(),
    );
    let workflow = crate::fresh_device_recovery::FreshDeviceRecovery::new(engine);
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("replacement device signer is unavailable"))?;
    anyhow::ensure!(
        signer.device_id() == Some(expected_device.as_str()),
        "pending recovery signer belongs to another device"
    );
    let context =
        signer.publication_context(&arkret_sdk::ActorId::account(expected_account.clone()))?;
    // Exact R is retried unchanged; no new receipt/step/signature is minted.
    let transaction = workflow
        .create_or_resume(create, local.staged_secret_ref, &context)
        .await?;
    let SecurityTransaction::Recovery(completed) = &transaction;
    pcr.check_receipt(&completed.recovery_receipt)?;
    completed_recovery(&transaction).map(Some)
}

#[cfg(test)]
mod tests {

    use super::*;

    fn hash(value: &impl serde::Serialize) -> Hash {
        Hash::new(arkret_sdk::canonical::sha256_digest(
            arkret_sdk::canonical::canonical_json_bytes(value).unwrap(),
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn identity_unit_and_terminal_sign_without_any_old_checkpoint_secret() {
        let (words, material, policy, session, principal) =
            crate::recovery_flow::verified_recovery_fixture();
        let proof =
            crate::recovery_flow::build_recovery_unlock_proof_from_words(&session, &policy, &words)
                .unwrap();
        let arkret_sdk::RecoverySessionProof::RecoveryUnlock(unlock) = &proof else {
            panic!("expected the mnemonic proof");
        };
        // This unit test models the already verified source snapshot. Native
        // policy admission and server fencing require their separate live test.
        let summary = arkret_models_crypto::RecoverySessionProofSummary {
            kind: RecoveryProofKind::RecoveryUnlock,
            proof_digest: hash(
                &crate::recovery_flow::recovery_unlock_transcript(
                    &session,
                    unlock.verification_method.clone(),
                )
                .unwrap(),
            ),
        };
        let outcome = arkret_sdk::RecoverySessionProofSubmitResponseBody {
            recovery_session_id: session.recovery_session_id.clone(),
            proof_summary: summary.clone(),
        };
        let mut verified = session.clone();
        verified.state = arkret_sdk::RecoverySessionState::Verified;
        verified.proof_summary = Some(summary);
        let signer = crate::event_signer::build_ed25519_device_signer(
            [41; 32],
            principal.as_str(),
            session.requesting_device_id.as_str(),
        );
        let store = crate::secure_key_store::MemorySecureKeyStore::default();
        assert!(
            crate::mls::runtime::load_account_mls_secret(&store, &session.account_id)
                .unwrap()
                .is_none()
        );
        let core =
            crate::recovery_flow::endpoint_policy_core(policy.policy.as_ref().unwrap()).unwrap();
        let prior = garth::endpoint_auth::recovery_generation(
            &store,
            &session.account_id,
            session.current_device_generation,
            &core,
            &session.current_endpoint_auth_bundle,
            session.created_at,
        )
        .await
        .unwrap();
        let mut forged = session.current_endpoint_auth_bundle.clone();
        forged.generation_entries[0].certificate.anchor_signing_key =
            arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode([99; 32])).unwrap();
        assert!(
            garth::endpoint_auth::recovery_generation(
                &store,
                &session.account_id,
                session.current_device_generation,
                &core,
                &forged,
                session.created_at
            )
            .await
            .is_err()
        );
        let prepared = prepare_verified_pcr_policy_recovery(
            &prior,
            &material,
            &principal,
            &session,
            RecoveryAuthorization::Submitted(&proof, &outcome),
            verified.clone(),
            &signer,
            &store,
        )
        .await
        .unwrap();
        let create = prepared.security_transaction_create_request_body;
        arkret_sdk::VerifiedSubmission::verify(
            SecurityTransactionCreateRequestBody::Recovery(create.clone()),
            |_| Ok(prepared.publication_context.clone()),
        )
        .unwrap();
        let receipt = &create.recovery_receipt;
        let head = &session.realm_stream_head;
        let realm = head.stream_ref.realm_id().unwrap();
        let pcr = RecoveryPcr {
            realm,
            head: Some(head),
        };
        pcr.check_receipt(receipt).unwrap();
        let mut fork = receipt.clone();
        fork.recovery_unit.predecessor_ref = arkret_sdk::StreamCommitId::from_digest([17; 32]);
        assert!(pcr.check_receipt(&fork).is_err());
        let wrong =
            crate::test_support::realm_id("ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1");
        assert!(
            RecoveryPcr {
                realm: &wrong,
                head: None
            }
            .check_receipt(receipt)
            .is_err()
        );
        assert!(receipt.unlocked_backups.is_empty());
        assert_eq!(receipt.welcome_count, 0);
        assert_eq!(
            receipt.previous_device_generation,
            session.current_device_generation
        );
        assert_eq!(
            receipt.new_device_generation,
            session.current_device_generation + 1
        );
        assert_eq!(receipt.account_id, session.account_id);
        assert_eq!(receipt.new_device_id, session.requesting_device_id);
        let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]).verifying_key();
        let signature = ed25519_dalek::Signature::from_slice(
            &arkret_sdk::base64url_decode(receipt.signature_proof.signature.as_str()).unwrap(),
        )
        .unwrap();
        key.verify_strict(&receipt.signature_transcript_bytes().unwrap(), &signature)
            .unwrap();
        let mut rebound = receipt.clone();
        rebound.new_device_generation += 1;
        assert!(
            rebound.validate().is_err(),
            "native Event/R generation binding must reject changed generation before signing"
        );
        assert!(
            crate::mls::runtime::load_account_mls_secret(&store, &session.account_id)
                .unwrap()
                .is_none()
        );
        assert!(
            crate::mls::runtime::load_device_hpke_keypair(
                &store,
                &session.account_id,
                &session.requesting_device_id,
            )
            .unwrap()
            .is_some()
        );
        for mismatch in ["key", "station", "proof", "transcript", "pending"] {
            let mut outcome = outcome.clone();
            let mut changed = verified.clone();
            let signer = crate::event_signer::build_ed25519_device_signer(
                if mismatch == "key" {
                    [42; 32]
                } else {
                    [41; 32]
                },
                principal.as_str(),
                session.requesting_device_id.as_str(),
            );
            match mismatch {
                "station" => {
                    changed.account_id.station_id = arkret_sdk::DidCoreId::new(
                        "ak:did_core:webvh:zOther:other-station.example".to_owned(),
                    )
                    .unwrap()
                }
                "proof" => {
                    changed.proof_summary.as_mut().unwrap().proof_digest = hash(&"other proof")
                }
                "transcript" => {
                    outcome.proof_summary.proof_digest = hash(&"other transcript");
                    changed.proof_summary = Some(outcome.proof_summary.clone());
                }
                "pending" => changed.state = arkret_sdk::RecoverySessionState::Pending,
                _ => {}
            }
            let empty = crate::secure_key_store::MemorySecureKeyStore::default();
            assert!(
                prepare_verified_pcr_policy_recovery(
                    &prior,
                    &material,
                    &principal,
                    &session,
                    RecoveryAuthorization::Submitted(&proof, &outcome),
                    changed,
                    &signer,
                    &empty,
                )
                .await
                .is_err(),
                "{mismatch}"
            );
        }
    }

    #[test]
    fn recovery_generation_is_the_single_checked_successor() {
        assert_eq!(next_recovery_device_generation(7).unwrap(), 8);
        assert!(next_recovery_device_generation(0).is_err());
        assert!(next_recovery_device_generation(u64::MAX).is_err());
    }
}
