//! Server-mediated, out-of-band device-pairing helpers
//! (`crypto-media/device-lifecycle.md` §2.1.1).

use serde::{Deserialize, Serialize};

pub(crate) fn check_bootstrap_station(
    http: &arkret_sdk::http_client::Client,
    bootstrap: &arkret_sdk::DevicePairingBootstrap,
) -> anyhow::Result<()> {
    let base = url::Url::parse(&bootstrap.station_base_url)?;
    anyhow::ensure!(
        base.as_str().trim_end_matches('/') == http.base_url().as_str().trim_end_matches('/'),
        "pairing bootstrap belongs to another Station mount"
    );
    Ok(())
}

const PENDING_DEVICE_PAIRING_VERIFICATION_KEY: &str = "pending-device-pairing-verification.v1";

/// App-local out-of-band handoff. Protocol-owned server fields stay inside
/// the SDK bootstrap instead of being copied into another wire-shaped DTO.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolvedPairingApproval {
    pub proposal: arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal,
    pub bootstrap: arkret_sdk::DevicePairingBootstrap,
    pub target_proof: arkret_sdk::DevicePairingTargetProof,
    pub candidate_pop: arkret_sdk::DevicePairingCandidatePop,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_request_id: Option<arkret_wire::RequestId>,
}

/// Target-owned material retained across the OIDC navigation that follows a
/// staged device pairing.  This record is not authority: it only selects the
/// pending signer and the exact accepted Event that must be verified before
/// that signer can be promoted into an account namespace.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingDevicePairingVerification {
    pub principal_did: arkret_sdk::Did,
    pub transcript_digest: arkret_sdk::Hash,
    pub account_id: arkret_sdk::AccountId,
    pub request_id: arkret_sdk::DevicePairingRequestId,
    pub pairing_code: arkret_sdk::DevicePairingCode,
    pub device_id: arkret_sdk::DeviceId,
    pub target_proof: arkret_sdk::DevicePairingTargetProof,
    pub candidate_pop: arkret_sdk::DevicePairingCandidatePop,
}

impl PendingDevicePairingVerification {
    pub(crate) fn validate_for_handoff(
        &self,
        handoff: &crate::state::PendingAccountHandoff,
    ) -> anyhow::Result<()> {
        let principal_id = handoff
            .bound_principal_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("pairing handoff is not bound to a principal"))?;
        let principal_did = handoff
            .bound_principal_did
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("pairing handoff omitted the principal DID"))?;
        let expected_account =
            arkret_sdk::AccountId::new(principal_id.clone(), handoff.audience_id.clone());
        if &self.principal_did != principal_did
            || self.account_id != expected_account
            || self.device_id.as_str() != handoff.device_id
            || self.target_proof.device_id != self.device_id
            || self.target_proof.account_id != expected_account
            || self.candidate_pop.account_id != expected_account
        {
            anyhow::bail!("pending device pairing does not match the bound account handoff");
        }
        arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(
            &self.target_proof,
        )?;
        arkret_sdk::signatures::device_pairing::verify_device_pairing_candidate_pop(
            &self.candidate_pop,
        )?;
        let expected_subject = super::endpoint_issuance::device_subject(&self.target_proof)?;
        if self.candidate_pop.endpoint_subject != expected_subject {
            anyhow::bail!("pending device pairing candidate_pop subject differs from target_proof");
        }
        Ok(())
    }
}

pub(crate) async fn persist_pending_device_pairing_verification(
    pending: &crate::secure_key_store::PendingLocalStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    verification: &PendingDevicePairingVerification,
) -> anyhow::Result<()> {
    let encoded = serde_json::to_string(verification)?;
    pending
        .save_secret_durable(
            secure_store,
            PENDING_DEVICE_PAIRING_VERIFICATION_KEY,
            &encoded,
        )
        .await?;
    Ok(())
}

pub(crate) fn load_pending_device_pairing_verification(
    pending: &crate::secure_key_store::PendingLocalStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<Option<PendingDevicePairingVerification>> {
    pending
        .load_secret(secure_store, PENDING_DEVICE_PAIRING_VERIFICATION_KEY)?
        .map(|encoded| serde_json::from_str(&encoded).map_err(anyhow::Error::from))
        .transpose()
}

pub(crate) fn clear_pending_device_pairing_verification(
    pending: &crate::secure_key_store::PendingLocalStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<()> {
    pending.delete_secret(secure_store, PENDING_DEVICE_PAIRING_VERIFICATION_KEY)?;
    Ok(())
}

fn accepted_device_generation_ref(
    authority: &arkret_sdk::AccountId,
    generation: &crate::identity::authoring_generation::AuthoringGeneration,
) -> anyhow::Result<u64> {
    if generation.authority_model
        != crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice
        || generation.authority_principal_id != authority.principal_id
    {
        anyhow::bail!("pairing requires the approving account's accepted-device generation");
    }
    let generation_ref = generation
        .generation_ref
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("verified PCR generation is not a canonical integer"))?;
    if generation_ref == 0 || generation_ref.to_string() != generation.generation_ref {
        anyhow::bail!("verified PCR generation is not a canonical positive integer");
    }
    Ok(generation_ref)
}

fn verified_current_pairing_generation(
    authority: &arkret_sdk::AccountId,
    approving_device: &arkret_sdk::DeviceId,
) -> anyhow::Result<u64> {
    let generation = crate::identity::authoring_generation::cached_principal_authoring_generation(
        authority,
        approving_device.as_str(),
    )
    .ok_or_else(|| {
        anyhow::anyhow!(
            "pairing requires a Station-verified current PCR generation for the approving device"
        )
    })?;
    accepted_device_generation_ref(authority, &generation)
}

fn validate_pair_request_against_target_proof(
    proof: &arkret_sdk::DevicePairingTargetProof,
    request: &arkret_sdk::AccountDevicePairRequestBody,
    digest: &arkret_sdk::Hash,
) -> anyhow::Result<()> {
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(proof)?;
    let event = &request.authorize_event.event;
    let payload = arkret_sdk::DeviceAuthorizePayload::try_from(event)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let requested_key = arkret_sdk::base64url_decode(request.new_device_public_key.key.as_bytes())
        .map_err(|error| anyhow::anyhow!("decode requested pairing key: {error}"))?;
    let proof_key = arkret_sdk::decode_ed25519_multibase(
        proof
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| anyhow::anyhow!("pairing proof key is not a did:key"))?,
    )
    .map_err(|error| anyhow::anyhow!("decode pairing proof key: {error}"))?;
    if event.actor_id.as_account_id() != Some(&proof.account_id)
        || request.new_device_public_key.device_id.as_str() != proof.device_id.as_str()
        || requested_key.as_slice() != proof_key.as_slice()
        || payload.device_id != proof.device_id
        || payload.device_public_key_did.as_str() != proof.device_public_key_did.as_str()
        || payload.hpke_key != proof.hpke_key
        || payload.algorithms != proof.algorithms
        || payload.device_key_algorithm.as_str() != "Ed25519"
        || payload.authorization_binding_kind
            != arkret_sdk::DeviceAuthorizationBindingKind::AcceptedDevice
        || payload.device_signature != proof.device_signature
        || payload.pairing_challenge_transcript_digest.as_ref() != Some(digest)
        || payload.pairing_proof_context.as_ref() != Some(&proof.context())
    {
        anyhow::bail!("pairing target proof does not match the exact pair request/Event");
    }
    Ok(())
}

/// Sort and deduplicate algorithm identifiers in canonical UTF-8 bytewise order
/// before signing any device-pairing proof (`0810` §2.1). Verifiers MUST NEVER
/// re-sort received `algorithms` arrays prior to signature verification.
pub(crate) fn canonicalize_algorithms_before_signing(
    mut algorithms: Vec<arkret_sdk::NonEmptyString>,
) -> Vec<arkret_sdk::NonEmptyString> {
    algorithms.sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
    algorithms.dedup();
    algorithms
}

pub(crate) fn canonical_target_device_algorithms() -> anyhow::Result<Vec<arkret_sdk::NonEmptyString>>
{
    Ok(canonicalize_algorithms_before_signing(vec![
        arkret_sdk::NonEmptyString::new(
            arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned(),
        )
        .map_err(anyhow::Error::msg)?,
        arkret_sdk::NonEmptyString::new(arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned())
            .map_err(anyhow::Error::msg)?,
    ]))
}

/// Extract and validate the bound account's current `device_generation` from
/// `AccountOnboardingState.current_endpoint_auth_bundle` (`ak.gate.account.read.onboarding.v1`),
/// enforcing any retained local generation floor.
pub(crate) fn extract_onboarding_device_generation(
    authority: &arkret_sdk::AccountId,
    onboarding: &arkret_sdk::AccountOnboardingState,
    min_retained_generation: u64,
) -> anyhow::Result<u64> {
    onboarding
        .validate()
        .map_err(|error| anyhow::anyhow!("invalid account onboarding state: {error}"))?;
    let bundle = onboarding
        .current_endpoint_auth_bundle
        .as_ref()
        .ok_or_else(|| {
            anyhow::anyhow!("bound account onboarding omitted current_endpoint_auth_bundle")
        })?;
    anyhow::ensure!(
        &bundle.account_id == authority,
        "onboarding current_endpoint_auth_bundle belongs to another AccountId"
    );
    anyhow::ensure!(
        bundle.capability_certificates.is_empty(),
        "onboarding current_endpoint_auth_bundle must not carry delegated capability certificates"
    );
    let anchor = &bundle
        .generation_entries
        .last()
        .ok_or_else(|| anyhow::anyhow!("onboarding current_endpoint_auth_bundle has no anchor"))?
        .certificate;
    let generation = anchor.device_generation;
    anyhow::ensure!(
        (1..=9_007_199_254_740_991).contains(&generation)
            && bundle.generation_entries.len() as u64 == generation,
        "onboarding current_endpoint_auth_bundle generation chain is non-contiguous"
    );
    anyhow::ensure!(
        generation >= min_retained_generation,
        "onboarding current_endpoint_auth_bundle generation ({generation}) regressed below retained floor ({min_retained_generation})"
    );
    Ok(generation)
}

/// Unpack `DevicePairingResolveResponseBody` (`0810` §2.1 / `0802`), supporting
/// both same-account authenticated `Preview` (which supplies `{bootstrap, target_proof,
/// candidate_pop}` directly without out-of-band link parameters) and anonymous `Bootstrap`
/// (which requires out-of-band `target_proof` and `candidate_pop` from the scanned link).
pub(crate) fn unpack_device_pairing_resolve_response(
    response: arkret_sdk::DevicePairingResolveResponseBody,
    link_target_proof: Option<arkret_sdk::DevicePairingTargetProof>,
    link_candidate_pop: Option<arkret_sdk::DevicePairingCandidatePop>,
) -> anyhow::Result<(
    arkret_sdk::DevicePairingBootstrap,
    arkret_sdk::DevicePairingTargetProof,
    arkret_sdk::DevicePairingCandidatePop,
)> {
    match response {
        arkret_sdk::DevicePairingResolveResponseBody::Preview {
            bootstrap,
            target_proof,
            candidate_pop,
        } => {
            if let Some(link_proof) = link_target_proof.as_ref() {
                anyhow::ensure!(
                    arkret_sdk::canonical::canonical_sha256(link_proof)?
                        == arkret_sdk::canonical::canonical_sha256(&target_proof)?,
                    "pairing link target_proof differs from authenticated resolve preview"
                );
            }
            if let Some(link_pop) = link_candidate_pop.as_ref() {
                anyhow::ensure!(
                    arkret_sdk::canonical::canonical_sha256(link_pop)?
                        == arkret_sdk::canonical::canonical_sha256(&candidate_pop)?,
                    "pairing link candidate_pop differs from authenticated resolve preview"
                );
            }
            Ok((bootstrap, target_proof, candidate_pop))
        }
        arkret_sdk::DevicePairingResolveResponseBody::Bootstrap(bootstrap) => {
            let target_proof = link_target_proof.ok_or_else(|| {
                anyhow::anyhow!(
                    "anonymous pairing resolve requires target_proof in the pairing link"
                )
            })?;
            let candidate_pop = link_candidate_pop.ok_or_else(|| {
                anyhow::anyhow!(
                    "anonymous pairing resolve requires candidate_pop in the pairing link"
                )
            })?;
            Ok((bootstrap, target_proof, candidate_pop))
        }
    }
}

pub async fn sign_target_proof(
    signer: &crate::event_signer::InksonEventSigner,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    context: arkret_sdk::PairingProofContext,
) -> anyhow::Result<arkret_sdk::DevicePairingTargetProof> {
    let signer_device = signer
        .device_id()
        .ok_or_else(|| anyhow::anyhow!("device pairing signer is not bound to a device"))?;
    if signer_device != device_id.as_str() {
        anyhow::bail!("device pairing signer does not match the target device");
    }
    let public_key_multibase = signer
        .public_key_multibase()
        .ok_or_else(|| anyhow::anyhow!("target device signer cannot expose its Ed25519 key"))?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let (_, hpke_public_key) = crate::mls::runtime::load_or_create_device_hpke_keypair_durable(
        secure_store.as_ref(),
        authority,
        device_id,
    )
    .await?;
    // device-lifecycle.md 5.4.1 item 5: the account this device is joining is a
    // signed member, so the proof can only be authored once the candidate holds
    // its pending account handoff. Pre-sort and deduplicate `algorithms` before
    // constructing the signed transcript (`0810` §2.1).
    let algorithms = canonical_target_device_algorithms()?;
    let unsigned = arkret_sdk::UnsignedDevicePairingTargetProof::new(
        authority.clone(),
        device_id.clone(),
        arkret_sdk::DidKey::new(format!("did:key:{public_key_multibase}"))
            .map_err(anyhow::Error::msg)?,
        arkret_sdk::NonEmptyString::new(crate::identity::did_key::encode_x25519_multibase(
            &hpke_public_key,
        ))
        .map_err(anyhow::Error::msg)?,
        algorithms,
        context,
    )?;
    let signature = arkret_sdk::NonEmptyString::new(arkret_sdk::base64url_encode(
        signer.sign_raw(&unsigned.signing_input()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    let attestation =
        unsigned.attach_signature(arkret_sdk::SignatureMaterial::NonEmptyString(signature));
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(&attestation)?;
    Ok(attestation)
}

/// Sign `DevicePairingCandidatePop` (`ak.endpoint_auth.capability_candidate_pop.v1`)
/// over `{account_id, device_generation, endpoint_subject, candidate_issued_at}`
/// using the exact pre-sorted `algorithms` already bound in `target_proof` (`0810` §2.1).
pub fn sign_candidate_pop(
    signer: &crate::event_signer::InksonEventSigner,
    target_proof: &arkret_sdk::DevicePairingTargetProof,
    device_generation: u64,
    candidate_issued_at: arkret_canonical::Timestamp,
) -> anyhow::Result<arkret_sdk::DevicePairingCandidatePop> {
    let signer_device = signer
        .device_id()
        .ok_or_else(|| anyhow::anyhow!("device pairing signer is not bound to a device"))?;
    anyhow::ensure!(
        signer_device == target_proof.device_id.as_str(),
        "device pairing signer does not match target_proof device_id"
    );
    let endpoint_subject = super::endpoint_issuance::device_subject(target_proof)?;
    anyhow::ensure!(
        signer.public_key_base64url().as_deref() == Some(endpoint_subject.signing_key().as_str()),
        "device pairing signer key differs from target_proof signing key"
    );
    let mut candidate_pop = arkret_sdk::DevicePairingCandidatePop {
        account_id: target_proof.account_id.clone(),
        device_generation,
        endpoint_subject,
        candidate_issued_at: arkret_sdk::canonical::normalize_timestamp_canonical(
            candidate_issued_at,
        ),
        candidate_pop_signature: arkret_sdk::Base64UrlString::new("A".repeat(86))
            .map_err(anyhow::Error::msg)?,
    };
    let signing_bytes = candidate_pop.signing_input()?;
    let signature = arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
        signer.sign_raw(&signing_bytes)?,
    ))
    .map_err(anyhow::Error::msg)?;
    candidate_pop.candidate_pop_signature = signature;
    arkret_sdk::signatures::device_pairing::verify_device_pairing_candidate_pop(&candidate_pop)?;
    Ok(candidate_pop)
}

/// Cross-check a received `(target_proof, candidate_pop)` pair strictly over
/// each proof's actual signed fields without re-sorting `algorithms` (`0810` §2.1).
pub(crate) fn verify_pairing_candidate_pop_matches_target_proof(
    expected_account: &arkret_sdk::AccountId,
    target_proof: &arkret_sdk::DevicePairingTargetProof,
    candidate_pop: &arkret_sdk::DevicePairingCandidatePop,
) -> anyhow::Result<arkret_wire::EndpointSubject> {
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(target_proof)?;
    arkret_sdk::signatures::device_pairing::verify_device_pairing_candidate_pop(candidate_pop)?;
    let subject = super::endpoint_issuance::device_subject(target_proof)?;
    anyhow::ensure!(
        &target_proof.account_id == expected_account
            && &candidate_pop.account_id == expected_account
            && candidate_pop.endpoint_subject == subject,
        "candidate_pop and target_proof do not bind the exact same account and human_device subject"
    );
    Ok(subject)
}

pub(crate) fn exchange_key(body: &impl Serialize) -> anyhow::Result<arkret_sdk::IdempotencyKey> {
    let bytes = arkret_sdk::canonical::canonical_json_bytes(body)?;
    arkret_sdk::IdempotencyKey::new(arkret_sdk::base64url_encode(
        arkret_sdk::canonical::sha256_bytes(&bytes),
    ))
    .map_err(anyhow::Error::msg)
}

/// After the approving user confirms the displayed code, verify the target's
/// possession attestation and only then author the exact authorize Event.  The
/// target never authors or supplies this Event.
pub async fn author_pairing_request_body(
    api: &crate::transport::TransportClient,
    payload: &ResolvedPairingApproval,
) -> anyhow::Result<arkret_sdk::AccountDevicePairRequestBody> {
    let attestation = payload.target_proof.clone();
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(&attestation)?;
    let new_device_public_key = payload.bootstrap.new_device_public_key.clone();
    if new_device_public_key.device_id.as_str() != attestation.device_id.as_str() {
        anyhow::bail!("pairing public key and target attestation name different devices");
    }
    let server_challenge =
        arkret_sdk::signatures::device_pairing::ServerDevicePairingChallenge::from_bootstrap(
            &payload.bootstrap,
        );
    let (_, digest) = arkret_sdk::signatures::device_pairing::server_device_pairing_transcript(
        &new_device_public_key,
        &server_challenge,
    )?;
    let active_scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("no active authority can approve device pairing"))?;
    // Same core, different Station is a different account and MUST be refused:
    // the comparison is over the whole AccountId, not its principal half.
    arkret_sdk::signatures::device_pairing::verify_server_device_pairing_target_proof(
        &new_device_public_key,
        &server_challenge,
        &active_scope.authority,
        &attestation,
        arkret_canonical::Timestamp::now(),
    )?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("no active device signer can approve device pairing"))?;
    let principal = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    if arkret_sdk::project_did_to_core_id(&principal)? != active_scope.authority.principal_id {
        anyhow::bail!("active pairing signer does not match the active authority");
    }
    if signer.device_id() != Some(active_scope.device_id.as_str()) {
        anyhow::bail!("active pairing signer does not match the active device");
    }
    let authorized_device_generation =
        verified_current_pairing_generation(&active_scope.authority, &active_scope.device_id)?;
    let authorizing_device = active_scope.device_id;
    let device_signature = match &attestation.device_signature {
        arkret_sdk::SignatureMaterial::NonEmptyString(value) => {
            arkret_sdk::Base64UrlString::new(value.as_str().to_owned())
                .map_err(anyhow::Error::msg)?
        }
        _ => anyhow::bail!("accepted-device target attestation must use a base64url signature"),
    };
    let subject = verify_pairing_candidate_pop_matches_target_proof(
        &active_scope.authority,
        &attestation,
        &payload.candidate_pop,
    )?;
    anyhow::ensure!(
        payload.candidate_pop.device_generation == authorized_device_generation,
        "pairing candidate_pop device_generation differs from current authorized generation"
    );
    anyhow::ensure!(
        payload.proposal.account_id == active_scope.authority
            && payload.proposal.issuer_device_id == authorizing_device
            && payload.proposal.endpoint_subject == subject
            && payload.proposal.device_generation == authorized_device_generation
            && payload.proposal.candidate_issued_at == payload.candidate_pop.candidate_issued_at,
        "candidate binding mismatch"
    );
    let now = arkret_canonical::Timestamp::now();
    anyhow::ensure!(
        now < payload.bootstrap.expires_at,
        "pairing bootstrap has expired"
    );
    let proof = payload
        .proposal
        .clone()
        .with_candidate_pop(payload.candidate_pop.candidate_pop_signature.clone())?;
    let http = api.sdk_http_client()?;
    let cert = super::endpoint_issuance::issue(
        &http,
        &active_scope.authority,
        subject,
        &payload.proposal,
        proof,
    )
    .await?;
    anyhow::ensure!(
        cert.device_generation == authorized_device_generation
            && cert.issuer_device_id == authorizing_device,
        "pairing authorization changed"
    );
    let created_at = cert.not_before;
    let principal_actor = arkret_sdk::project_did_to_core_id(&principal)?;
    let authorize_payload = arkret_sdk::DeviceAuthorizePayload {
        account_generation_certificate: None,
        expires_at: Some(cert.expires_at),
        endpoint_capability_certificate: Some(cert),
        device_id: attestation.device_id.clone(),
        device_public_key_did: arkret_wire::DidKey::new(
            attestation.device_public_key_did.as_str().to_owned(),
        )
        .map_err(anyhow::Error::msg)?,
        hpke_key: attestation.hpke_key.clone(),
        algorithms: attestation.algorithms.clone(),
        device_key_algorithm: arkret_sdk::NonEmptyString::new("Ed25519".to_owned())
            .map_err(anyhow::Error::msg)?,
        authorized_by: arkret_sdk::DeviceOrPrincipalRef::DeviceId(authorizing_device),
        scopes: None,
        not_before: created_at,
        authorization_binding_kind: arkret_sdk::DeviceAuthorizationBindingKind::AcceptedDevice,
        authorized_device_generation,
        device_signature: arkret_sdk::SignatureMaterial::NonEmptyString(
            arkret_sdk::NonEmptyString::new(device_signature.into_string())
                .map_err(anyhow::Error::msg)?,
        ),
        recovery_session_id: None,
        pairing_challenge_transcript_digest: Some(digest.clone()),
        pairing_proof_context: Some(attestation.context()),
        applet_id: None,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
    };
    authorize_payload
        .validate_wire_constraints()
        .map_err(anyhow::Error::msg)?;
    let http = api.sdk_http_client()?;
    let realm_id =
        crate::identity::principal_control::resolve_accepted(&http, &principal_actor).await?;
    let submitter = api.event_submitter()?;
    let authorize = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::DeviceAuthorize,
    >(realm_id.as_str(), principal.as_str(), authorize_payload)
    .created_at(created_at)
    .build_sdk_event("inkson-device-pairing")?;
    let authorized = submitter
        .author_independent_events(vec![authorize.into_intent()])
        .await?;
    let authorize_event = submitter
        .prepare_initial_submissions(&authorized)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("device authorize Event was not prepared"))?;

    let request = arkret_sdk::AccountDevicePairRequestBody {
        pairing_code: payload.bootstrap.pairing_code.clone(),
        new_device_public_key,
        authorize_event,
        display_name: payload
            .bootstrap
            .display_name
            .as_ref()
            .map(|value| value.as_str().to_owned()),
        device_metadata: payload.bootstrap.device_metadata.clone(),
        device_pairing_request_id: payload.bootstrap.device_pairing_request_id.clone(),
        claim_request_id: payload.claim_request_id.clone(),
    };
    validate_pair_request_against_target_proof(&attestation, &request, &digest)?;
    Ok(request)
}

/// Submit the target-bound authorize Event and require the gate's exact
/// authority-signed committed coordinate. There is no client-authored Seal or
/// parallel governance frontier.
pub async fn approve_device_pairing(
    api: &crate::transport::TransportClient,
    payload: &ResolvedPairingApproval,
) -> anyhow::Result<arkret_sdk::AccountDevicePairResponseBody> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("no active account can approve pairing"))?;
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let approving_account = scope.authority.clone();
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let local = crate::secure_key_store::UserLocalStore::new(scope.authority, scope.device_id)?;
    let retry_key = format!(
        "device-pairing-commit.{}",
        payload.bootstrap.device_pairing_request_id
    );
    let body: arkret_sdk::AccountDevicePairRequestBody = if let Some(saved) =
        local.load_secret(store.as_ref(), &retry_key)?
    {
        let body: arkret_sdk::AccountDevicePairRequestBody = serde_json::from_str(&saved)?;
        let challenge =
            arkret_sdk::signatures::device_pairing::ServerDevicePairingChallenge::from_bootstrap(
                &payload.bootstrap,
            );
        let (_, digest) = arkret_sdk::signatures::device_pairing::server_device_pairing_transcript(
            &payload.bootstrap.new_device_public_key,
            &challenge,
        )?;
        validate_pair_request_against_target_proof(&payload.target_proof, &body, &digest)?;
        if body.pairing_code != payload.bootstrap.pairing_code
            || body.device_pairing_request_id != payload.bootstrap.device_pairing_request_id
        {
            anyhow::bail!("pending pairing retry describes another target proof");
        }
        body
    } else {
        let body = author_pairing_request_body(api, payload).await?;
        local
            .save_secret_durable(store.as_ref(), &retry_key, &serde_json::to_string(&body)?)
            .await?;
        body
    };
    let authorize_event = body.authorize_event.event.clone();
    let client =
        crate::transport::own_station_results::client_for_http(&api.sdk_http_client()?).await?;
    let http = client.http_client()?;
    let authority =
        crate::identity::account_auth::AuthorityResolver::discover(api.base_url().as_str()).await?;
    check_bootstrap_station(&http, &payload.bootstrap)?;
    let authority_http = http.with_account_gate(&authority.gate_account_base_url)?;
    anyhow::ensure!(
        url::Url::parse(&authority.gate_account_base_url)?
            .origin()
            .ascii_serialization()
            == payload.bootstrap.gate_audience_uri,
        "pairing gate differs from trusted account authority"
    );
    let outcome = authority_http
        .account_device_pair(
            &crate::transport::own_station_results::verify_local_publication(&http, body).await?,
        )
        .await?;
    if outcome.authorized_event_ref != authorize_event.event_id {
        anyhow::bail!("device-pair gate returned another authorize Event reference");
    }
    let pcr = crate::identity::principal_control::resolve_accepted_for_authority(
        &http,
        &approving_account,
    )
    .await?;
    let committed = http
        .committed_event_get(&outcome.authorized_event_ref)
        .await?;
    let arkret_sdk::CommittedEventView::Full(full) = &committed else {
        anyhow::bail!("device-pair gate authorize Event is withheld instead of Full");
    };
    if full.event != authorize_event {
        anyhow::bail!("device-pair gate returned a mismatched committed authorize Event");
    }
    garth::own_station_results::verify_pairing_original(
        store.as_ref(),
        &http,
        &approving_account,
        &pcr,
        &outcome.authorized_event_ref,
        &committed,
    )
    .await?;
    anyhow::ensure!(
        epoch == crate::identity::device_directory::session_cache_epoch(),
        "pairing approval session changed"
    );
    if cfg!(feature = "contact-device-verification") {
        // Only this exact local approval has passed the original/commit checks.
        // Do not retain the private authorization or the pairing transcript.
        let signer = crate::event_signer::active_signer()
            .ok_or_else(|| anyhow::anyhow!("missing approver"))?;
        let device = arkret_sdk::DeviceId::new(
            signer
                .device_id()
                .ok_or_else(|| anyhow::anyhow!("missing approver device"))?,
        )?;
        let authority =
            crate::identity::device_directory::authenticated_device_authoring_authority(
                &http,
                &approving_account,
                &device,
                &signer,
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("approval device unavailable"))?;
        let authorized: arkret_sdk::DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(&authorize_event.payload)?)?;
        anyhow::ensure!(
            matches!(&authorized.authorized_by,arkret_sdk::DeviceOrPrincipalRef::DeviceId(id) if id==&device)
                && authorized.authorization_binding_kind
                    == arkret_sdk::DeviceAuthorizationBindingKind::AcceptedDevice
                && authorize_event
                    .producer_proof
                    .as_ref()
                    .is_some_and(
                        |proof| proof.verification_method.as_str() == signer.verification_method()
                    )
                && epoch == crate::identity::device_directory::session_cache_epoch(),
            "pairing approval context changed"
        );
        let approval = LocalApproval {
            approver: authority.device_projection.device_authorize_event_id,
            method: signer.verification_method().to_string(),
            authorization: authorize_event.event_id.clone(),
            candidate: authorized.device_id,
            generation: authorized.authorized_device_generation,
            key: authorized.device_public_key_did.as_str().to_owned(),
            commit: full.commit.commit_id.clone(),
        };
        local
            .save_secret_durable(
                store.as_ref(),
                &format!("direct-approval.{}", approval.authorization),
                &serde_json::to_string(&approval)?,
            )
            .await?;
    }
    Ok(outcome)
}

#[derive(Serialize, Deserialize)]
struct LocalApproval {
    approver: arkret_sdk::EventId,
    method: String,
    authorization: arkret_sdk::EventId,
    candidate: arkret_sdk::DeviceId,
    generation: u64,
    key: String,
    commit: arkret_sdk::StreamCommitId,
}

pub(crate) fn require_local_approval(
    approver: &arkret_models_collaboration::contact_trust::ContactVerificationDevice,
    candidate: &arkret_models_collaboration::contact_trust::ContactVerificationDevice,
) -> anyhow::Result<()> {
    let local = crate::secure_key_store::UserLocalStore::new(
        approver.account_id.clone(),
        approver.device_id.clone(),
    )?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let value = local
        .load_secret(
            secure.as_ref(),
            &format!("direct-approval.{}", candidate.device_authorize_event_id),
        )?
        .ok_or_else(|| anyhow::anyhow!("missing personal approval"))?;
    let approval: LocalApproval = serde_json::from_str(&value)?;
    let key = crate::identity::device_directory::public_key_from_directory_value(&approval.key)
        .ok_or_else(|| anyhow::anyhow!("invalid approval key"))?;
    anyhow::ensure!(
        approver.account_id == candidate.account_id
            && approver.device_id != candidate.device_id
            && approval.approver == approver.device_authorize_event_id
            && approval.method == approver.verification_method.as_str()
            && approval.authorization == candidate.device_authorize_event_id
            && approval.candidate == candidate.device_id
            && approval.generation == candidate.authorized_device_generation
            && arkret_sdk::base64url_encode(key.ed25519_bytes()?)
                == candidate.public_key_base64url.as_str(),
        "different approval"
    );
    Ok(())
}

/// Target-device fence before treating an `authorized` status as success.
/// The status row is only an index; trust comes from the exact accepted Event
/// and its target-owned attestation binding.
pub(crate) async fn verify_authorized_pairing_event_for_authority(
    http: &arkret_sdk::http_client::Client,
    pairing: &PendingDevicePairingVerification,
    outcome: &arkret_sdk::DevicePairingStatusResponseBody,
) -> anyhow::Result<arkret_sdk::Event> {
    let principal = &pairing.principal_did;
    let authority = &pairing.account_id;
    let attestation = &pairing.target_proof;
    let frozen_pop = &pairing.candidate_pop;
    let digest = &pairing.transcript_digest;
    outcome.validate()?;
    let expected_subject =
        verify_pairing_candidate_pop_matches_target_proof(authority, attestation, frozen_pop)?;
    let device_id = outcome
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("authorized pairing status omitted device_id"))?;
    let event_ref = outcome
        .authorized_event_ref
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("authorized pairing status omitted authorized_event_ref"))?;
    if device_id != &attestation.device_id {
        anyhow::bail!("authorized pairing status names another target device");
    }
    // device-lifecycle.md 5.4.1 item 5, target side: the account this device
    // signed itself into has to be the exact account it is now being installed
    // under. Comparing the whole AccountId is the point -- the same principal
    // core under a second Station is a different account.
    if attestation.account_id != *authority {
        anyhow::bail!("authorized pairing attestation was signed for another account");
    }
    let pcr =
        crate::identity::principal_control::resolve_accepted_for_authority(http, authority).await?;
    let resolved = http.committed_event_get(event_ref).await?;
    garth::own_station_results::verify_pairing_original(
        crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        http,
        authority,
        &pcr,
        event_ref,
        &resolved,
    )
    .await?;
    let arkret_sdk::CommittedEventView::Full(full) = resolved else {
        anyhow::bail!("authorized device Event is withheld");
    };
    let event = full.event;
    let principal_actor = arkret_sdk::project_did_to_core_id(principal)?;
    if authority.principal_id != principal_actor {
        anyhow::bail!("pairing authority does not match the target principal");
    }
    if event.kind != arkret_sdk::EventKind::DeviceAuthorize
        || event.actor_id != arkret_sdk::ActorId::account(authority.clone())
    {
        anyhow::bail!(
            "authorized pairing status does not reference this principal's authorize Event"
        );
    }
    if event.require_realm_id()? != pcr {
        anyhow::bail!("authorized pairing Event is outside the principal control Realm");
    }
    let payload: arkret_sdk::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    let cert = payload
        .endpoint_capability_certificate
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing accepted pairing certificate"))?;
    cert.validate_shape().map_err(anyhow::Error::from)?;
    anyhow::ensure!(
        cert.account_id == frozen_pop.account_id
            && cert.device_generation == frozen_pop.device_generation
            && (1..=2).contains(&cert.delegation_depth)
            && cert.endpoint_subject == expected_subject
            && cert.candidate_issued_at == frozen_pop.candidate_issued_at
            && cert.not_before < cert.expires_at
            && cert.expires_at - cert.not_before <= jiff::SignedDuration::from_hours(90 * 24)
            && cert.candidate_pop_signature == frozen_pop.candidate_pop_signature
            && matches!(
                &payload.authorized_by,
                arkret_sdk::DeviceOrPrincipalRef::DeviceId(device)
                    if device == &cert.issuer_device_id
            ),
        "accepted device differs from the locally signed candidate_pop"
    );
    if payload.device_id != attestation.device_id
        || payload.device_public_key_did.as_str() != attestation.device_public_key_did.as_str()
        || payload.hpke_key != attestation.hpke_key
        || payload.algorithms != attestation.algorithms
        || payload.authorization_binding_kind
            != arkret_sdk::DeviceAuthorizationBindingKind::AcceptedDevice
        || payload.device_signature != attestation.device_signature
        || payload.pairing_challenge_transcript_digest.as_ref() != Some(digest)
        || payload.pairing_proof_context.as_ref() != Some(&attestation.context())
        || !event
            .producer_proof
            .as_ref()
            .is_some_and(|proof| {
                proof
                    .verification_method
                    .as_str()
                    .strip_prefix(principal.as_str())
                    .is_some_and(|suffix| suffix.starts_with('#'))
                    && matches!(&payload.authorized_by, arkret_sdk::DeviceOrPrincipalRef::DeviceId(device)
                        if proof.verification_method.as_str().split_once('#').map(|(_, fragment)| fragment) == Some(device.as_str()))
            })
    {
        anyhow::bail!("authorized pairing Event does not match the target attestation");
    }
    Ok(event)
}

pub(crate) fn current_pairing_authorization(
    directory: &[arkret_sdk::AccountDeviceSummary],
    device_id: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::EventId,
) -> bool {
    let mut devices = directory
        .iter()
        .filter(|device| &device.device_id == device_id);
    devices.next().is_some_and(|device| {
        device.status == arkret_models_identity::DeviceSummaryStatus::Active
            && device.authorized_event_ref.as_ref() == Some(expected)
            && device.revoked_at.is_none()
            && device.verification_state
                == arkret_models_identity::DeviceSummaryVerificationState::Verified
            && device.verification_source
                == Some(arkret_models_identity::DeviceSummaryVerificationSource::PairingCode)
    }) && devices.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::authoring_generation::{AuthoringAuthorityModel, AuthoringGeneration};

    fn account(principal: &str) -> arkret_sdk::AccountId {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(principal).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap(),
        )
    }

    #[test]
    fn pairing_requires_one_current_authorization_for_the_frozen_target() {
        let current: arkret_sdk::AccountDeviceSummary = serde_json::from_value(serde_json::json!({
            "device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
            "status": "active",
            "verification_state": "verified",
            "verification_source": "pairing_code",
            "authorized_event_id": "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
        }))
        .unwrap();
        let check = |rows: &[arkret_sdk::AccountDeviceSummary]| {
            current_pairing_authorization(
                rows,
                &current.device_id,
                current.authorized_event_ref.as_ref().unwrap(),
            )
        };
        assert!(check(std::slice::from_ref(&current)));
        assert!(!check(&[]));
        assert!(!check(&[current.clone(), current.clone()]));
        let mut stale = current.clone();
        stale.authorized_event_ref = None;
        assert!(!check(&[stale]));
        let mut revoked = current.clone();
        revoked.revoked_at = Some(arkret_canonical::Timestamp::now());
        assert!(!check(&[revoked]));
        let mut unverified = current.clone();
        unverified.verification_source = None;
        assert!(!check(&[unverified]));
    }

    #[test]
    fn pairing_generation_requires_exact_accepted_device_projection() {
        let authority = account("ak:did_core:webvh:z6mkprincipal");
        let current = AuthoringGeneration {
            authority_model: AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: authority.principal_id.clone(),
            generation_ref: "7".to_owned(),
        };
        assert_eq!(
            accepted_device_generation_ref(&authority, &current).unwrap(),
            7
        );

        let mut invalid = current.clone();
        invalid.generation_ref = "07".to_owned();
        assert!(accepted_device_generation_ref(&authority, &invalid).is_err());

        invalid = current.clone();
        invalid.authority_model = AuthoringAuthorityModel::Agent;
        assert!(accepted_device_generation_ref(&authority, &invalid).is_err());

        invalid = current;
        invalid.authority_principal_id =
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkother").unwrap();
        assert!(accepted_device_generation_ref(&authority, &invalid).is_err());
    }

    fn sample_onboarding_bundle(
        authority: &arkret_sdk::AccountId,
        generations: u64,
    ) -> arkret_wire::EndpointAuthBundle {
        let issued_at: arkret_canonical::Timestamp = "2026-08-01T00:00:00.000Z".parse().unwrap();
        let zero_digest = arkret_sdk::Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        let sig = arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap();
        let key32 =
            arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode([7u8; 32])).unwrap();
        let hpke32 =
            arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode([11u8; 32])).unwrap();
        let policy = arkret_wire::EndpointRecoveryPolicyCore {
            policy_revision: 1,
            policy_digest: zero_digest.clone(),
            custody_mode: arkret_wire::EndpointCustodyMode::SelfCustodial,
            methods: vec![],
            cooldown_ms: 0,
            not_before: issued_at,
            expires_at: None,
        };
        let mut generation_entries: Vec<arkret_wire::EndpointGenerationEntry> = Vec::new();
        for g in 1..=generations {
            let previous_generation_cert_digest = generation_entries.last().map(|prev| {
                arkret_sdk::Hash::new(
                    arkret_sdk::canonical::canonical_sha256(&prev.certificate).unwrap(),
                )
                .unwrap()
            });
            let previous_policy_digest = generation_entries.last().map(|prev| {
                arkret_sdk::Hash::new(
                    arkret_sdk::canonical::canonical_sha256(
                        &prev.certificate.initial_recovery_policy,
                    )
                    .unwrap(),
                )
                .unwrap()
            });
            generation_entries.push(arkret_wire::EndpointGenerationEntry {
                certificate: arkret_wire::AccountGenerationCert {
                    account_id: authority.clone(),
                    device_generation: g,
                    anchor_device_id: arkret_wire::DeviceId::new(format!(
                        "ak:device:0196419b-0000-7000-8000-{g:012}"
                    ))
                    .unwrap(),
                    anchor_signing_key: key32.clone(),
                    anchor_hpke_key: hpke32.clone(),
                    anchor_algorithms: vec![
                        "Ed25519".to_owned(),
                        arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned(),
                    ],
                    initial_recovery_policy: policy.clone(),
                    previous_generation_cert_digest,
                    previous_policy_digest,
                    issued_at,
                    anchor_device_pop_signature: sig.clone(),
                    authority_proof: arkret_wire::EndpointAuthorityProof {
                        method: arkret_wire::EndpointAuthorityMethod::DidRoot,
                        signer_kids: vec![
                            arkret_wire::DidUrl::new("did:webvh:z6mkprincipal:example.com#key-1")
                                .unwrap(),
                        ],
                        device_witnesses: vec![],
                        recovery_service_audience: None,
                        signatures: vec![sig.clone()],
                    },
                },
                policy_updates: vec![],
            });
        }
        arkret_wire::EndpointAuthBundle {
            service_resolutions: vec![],
            account_id: authority.clone(),
            did_webvh_control_proof: arkret_wire::ResolutionMethodHistoryEvidence::WebvhLog {
                boundary: arkret_wire::ResolutionMethodEvidenceBoundary {
                    from_method_history_head: "fixture-head".into(),
                    to_method_history_head: "fixture-head".into(),
                    from_version_id: "1-fixture".into(),
                    to_version_id: "1-fixture".into(),
                },
                evidence: arkret_wire::DidBindingEvidenceReceipt {
                    kind: arkret_wire::DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                    method: "webvh".into(),
                    document_digest: zero_digest.clone(),
                    method_proofs: vec![arkret_wire::DidBindingMethodProof {
                        kind: arkret_wire::DidBindingMethodProofKind::WebvhLog,
                        history_head: "fixture-head".into(),
                        witnesses: vec![],
                        witness_proofs_digest: zero_digest,
                    }],
                },
                log_entries: vec![
                    serde_json::from_value(serde_json::json!({
                        "versionId": "1-fixture",
                        "versionTime": "2026-08-01T00:00:00.000Z",
                        "parameters": {"method": "did:webvh:1.0"},
                        "state": {"id": "did:webvh:z6mkprincipal:example.com"},
                        "proof": [{"type": "DataIntegrityProof"}]
                    }))
                    .unwrap(),
                ],
                witness_records: vec![],
            },
            generation_entries,
            capability_certificates: vec![],
        }
    }

    #[test]
    fn four_step_pairing_presorts_algorithms_reads_onboarding_generation_and_handles_resolve_variants()
     {
        use ed25519_dalek::Signer as _;

        // 1. Pre-sort & deduplicate algorithms before signing target_proof and candidate_pop.
        let unsorted = vec![
            arkret_sdk::NonEmptyString::new(arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned())
                .unwrap(),
            arkret_sdk::NonEmptyString::new(
                arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned(),
            )
            .unwrap(),
            arkret_sdk::NonEmptyString::new(arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned())
                .unwrap(),
        ];
        let sorted = canonicalize_algorithms_before_signing(unsorted);
        assert_eq!(sorted.len(), 2);
        assert!(sorted[0].as_str().as_bytes() < sorted[1].as_str().as_bytes());
        assert_eq!(sorted, canonical_target_device_algorithms().unwrap());

        // 2. Read current_endpoint_auth_bundle from AccountOnboardingState (`onboarding.v1`).
        let principal_did =
            arkret_sdk::Did::new("did:webvh:z6mkprincipal:example.com".to_owned()).unwrap();
        let principal_core = arkret_sdk::project_did_to_core_id(&principal_did).unwrap();
        let authority = arkret_sdk::AccountId::new(
            principal_core.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap(),
        );
        let onboarding = arkret_sdk::AccountOnboardingState {
            handoff_request_id: arkret_wire::RequestId::new(
                "ak:request:0196419b-0000-7000-8000-000000000010",
            )
            .unwrap(),
            account_subject: arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            observed_at: "2026-08-01T00:01:00.000Z".parse().unwrap(),
            binding: arkret_sdk::AccountHandoffBinding::Bound {
                principal_id: principal_core,
                did: principal_did.clone(),
            },
            goal: arkret_sdk::AccountOnboardingGoal::CompleteIdentity,
            current_endpoint_auth_bundle: Some(sample_onboarding_bundle(&authority, 2)),
        };
        let generation = extract_onboarding_device_generation(&authority, &onboarding, 1).unwrap();
        assert_eq!(generation, 2);
        // Retained generation floor above onboarding bundle must fail closed.
        assert!(extract_onboarding_device_generation(&authority, &onboarding, 3).is_err());

        // 3. Sign target_proof + candidate_pop with pre-sorted algorithms and verify no-resort
        //    rule.
        let seed = [0x42_u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000099").unwrap();
        let signer = crate::event_signer::build_ed25519_device_signer(
            seed,
            principal_did.as_str(),
            device_id.as_str(),
        );
        let mut hpke_multicodec = vec![0xec, 1];
        hpke_multicodec.extend_from_slice(&[0x55_u8; 32]);
        let issued_at: arkret_canonical::Timestamp = "2026-08-01T00:01:00.000Z".parse().unwrap();
        let nonce =
            arkret_sdk::DevicePairingNonce::new(arkret_sdk::base64url_encode([0x11_u8; 16]))
                .unwrap();
        let unsigned_target = arkret_sdk::UnsignedDevicePairingTargetProof::new(
            authority.clone(),
            device_id.clone(),
            arkret_sdk::DidKey::new(format!(
                "did:key:{}",
                arkret_sdk::ed25519_pubkey_to_did_key_multibase(&pub_bytes)
            ))
            .unwrap(),
            arkret_sdk::NonEmptyString::new(arkret_sdk::canonical::encode_multibase_base58btc(
                hpke_multicodec,
            ))
            .unwrap(),
            sorted,
            arkret_sdk::PairingProofContext {
                gate_audience_uri: "https://auth.example".to_owned(),
                client_nonce: nonce.clone(),
                issued_at,
            },
        )
        .unwrap();
        let target_sig = signing_key.sign(&unsigned_target.signing_input().unwrap());
        let target_proof =
            unsigned_target.attach_signature(arkret_sdk::SignatureMaterial::NonEmptyString(
                arkret_sdk::NonEmptyString::new(arkret_sdk::base64url_encode(
                    target_sig.to_bytes(),
                ))
                .unwrap(),
            ));
        let candidate_pop =
            sign_candidate_pop(&signer, &target_proof, generation, issued_at).unwrap();
        verify_pairing_candidate_pop_matches_target_proof(
            &authority,
            &target_proof,
            &candidate_pop,
        )
        .unwrap();

        // Mutating algorithm order after signing must be rejected without re-sorting.
        let mut reordered_pop = candidate_pop.clone();
        if let arkret_wire::EndpointSubject::HumanDevice { algorithms, .. } =
            &mut reordered_pop.endpoint_subject
        {
            algorithms.reverse();
        }
        assert!(
            arkret_sdk::signatures::device_pairing::verify_device_pairing_candidate_pop(
                &reordered_pop
            )
            .is_err()
        );

        // 4. DevicePairingResolveResponseBody (`Preview` vs `Bootstrap`) unpacking.
        let bootstrap = arkret_sdk::DevicePairingBootstrap {
            station_base_url: "https://station.example".to_owned(),
            device_pairing_request_id: arkret_sdk::DevicePairingRequestId::new(
                "device_pairing_request:0196419b-0000-7000-8000-0000000000aa".to_owned(),
            )
            .unwrap(),
            pairing_code: arkret_sdk::DevicePairingCode::new("7H2K9M4Q".to_owned()).unwrap(),
            new_device_public_key: arkret_sdk::PublicKey {
                kty: arkret_sdk::NonEmptyString::new("OKP".to_owned()).unwrap(),
                device_id,
                algorithm: arkret_sdk::NonEmptyString::new("Ed25519".to_owned()).unwrap(),
                key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(pub_bytes))
                    .unwrap(),
                key_digest: None,
            },
            client_nonce: nonce,
            gate_audience_uri: "https://auth.example".to_owned(),
            server_nonce: arkret_sdk::DevicePairingNonce::new(arkret_sdk::base64url_encode(
                [0x22_u8; 16],
            ))
            .unwrap(),
            display_name: None,
            device_metadata: None,
            expires_at: "2026-08-01T00:06:00.000Z".parse().unwrap(),
        };
        let (_, preview_proof, preview_pop) = unpack_device_pairing_resolve_response(
            arkret_sdk::DevicePairingResolveResponseBody::Preview {
                bootstrap: bootstrap.clone(),
                target_proof: target_proof.clone(),
                candidate_pop: candidate_pop.clone(),
            },
            None,
            None,
        )
        .unwrap();
        assert_eq!(preview_proof, target_proof);
        assert_eq!(preview_pop, candidate_pop);

        assert!(
            unpack_device_pairing_resolve_response(
                arkret_sdk::DevicePairingResolveResponseBody::Bootstrap(bootstrap.clone()),
                None,
                None,
            )
            .is_err()
        );
        let (_, anon_proof, anon_pop) = unpack_device_pairing_resolve_response(
            arkret_sdk::DevicePairingResolveResponseBody::Bootstrap(bootstrap),
            Some(target_proof.clone()),
            Some(candidate_pop.clone()),
        )
        .unwrap();
        assert_eq!(anon_proof, target_proof);
        assert_eq!(anon_pop, candidate_pop);
    }
}
