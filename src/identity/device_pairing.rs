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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation:
        Option<arkret_signatures::endpoint_auth::candidate::EndpointCapabilityCandidateProof>,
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
        {
            anyhow::bail!("pending device pairing does not match the bound account handoff");
        }
        arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(
            &self.target_proof,
        )?;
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

/// Bind the target's first proof to the durable staged request before handing
/// it to Coauth. Another tab or a retried poll may replay only the same proof.
pub(crate) async fn freeze_target_confirmation(
    handoff: &crate::state::PendingAccountHandoff,
    request: &arkret_sdk::DevicePairingRequestId,
    code: &arkret_sdk::DevicePairingCode,
    target: &arkret_sdk::DevicePairingTargetProof,
    proof: &arkret_signatures::endpoint_auth::candidate::EndpointCapabilityCandidateProof,
) -> anyhow::Result<()> {
    proof.verify()?;
    let pending = crate::secure_key_store::PendingLocalStore::new(target.device_id.clone());
    let key = pending.secret_key(PENDING_DEVICE_PAIRING_VERIFICATION_KEY);
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let raw = store
        .read_secret_bytes_durable(&key)
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing staged device pairing"))?;
    let mut staged: PendingDevicePairingVerification = serde_json::from_slice(&raw)?;
    staged.validate_for_handoff(handoff)?;
    anyhow::ensure!(
        &staged.request_id == request
            && &staged.pairing_code == code
            && arkret_sdk::canonical::canonical_sha256(&staged.target_proof)?
                == arkret_sdk::canonical::canonical_sha256(target)?
            && proof.proposal.account_id == staged.account_id
            && proof.proposal.endpoint_subject == super::endpoint_issuance::device_subject(target)?,
        "pairing confirmation differs from the staged target"
    );
    if let Some(frozen) = staged.confirmation.as_ref() {
        anyhow::ensure!(
            frozen == proof,
            "pairing proposal changed after confirmation"
        );
        return Ok(());
    }
    staged.confirmation = Some(proof.clone());
    let replacement = serde_json::to_vec(&staged)?;
    anyhow::ensure!(
        store
            .compare_exchange_secret_bytes_durable(&key, Some(&raw), &replacement)
            .await?,
        "device pairing changed concurrently"
    );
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
    // its pending account handoff.
    let unsigned = arkret_sdk::UnsignedDevicePairingTargetProof::new(
        authority.clone(),
        device_id.clone(),
        arkret_sdk::DidKey::new(format!("did:key:{public_key_multibase}"))
            .map_err(anyhow::Error::msg)?,
        arkret_sdk::NonEmptyString::new(crate::identity::did_key::encode_x25519_multibase(
            &hpke_public_key,
        ))
        .map_err(anyhow::Error::msg)?,
        vec![
            arkret_sdk::NonEmptyString::new(
                arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned(),
            )
            .map_err(anyhow::Error::msg)?,
            arkret_sdk::NonEmptyString::new(arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned())
                .map_err(anyhow::Error::msg)?,
        ],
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

pub(crate) fn exchange_key(body: &impl Serialize) -> anyhow::Result<arkret_sdk::IdempotencyKey> {
    let bytes = arkret_sdk::canonical::canonical_json_bytes(body)?;
    arkret_sdk::IdempotencyKey::new(arkret_sdk::base64url_encode(
        arkret_sdk::canonical::sha256_bytes(&bytes),
    ))
    .map_err(anyhow::Error::msg)
}

async fn collect_target_proof(
    gate: &arkret_sdk::http_client::Client,
    station: &arkret_sdk::http_client::Client,
    payload: &ResolvedPairingApproval,
) -> anyhow::Result<arkret_signatures::endpoint_auth::candidate::EndpointCapabilityCandidateProof> {
    use arkret_sdk::DevicePairingState as State;
    let proposal = &payload.proposal;
    proposal.validate_exchange(
        arkret_canonical::Timestamp::now(),
        proposal.device_generation,
    )?;
    let command = arkret_sdk::DevicePairingProposeRequestBody {
        device_pairing_request_id: payload.bootstrap.device_pairing_request_id.clone(),
        pairing_code: payload.bootstrap.pairing_code.clone(),
        candidate: proposal.clone().into(),
    };
    let mut status = gate
        .device_pairing_propose(&command, &exchange_key(&command)?)
        .await?;
    let poll = arkret_sdk::DevicePairingStatusRequestBody {
        device_pairing_request_id: command.device_pairing_request_id.clone(),
        pairing_code: command.pairing_code.clone(),
    };
    loop {
        let now = arkret_canonical::Timestamp::now();
        proposal.validate_exchange(now, proposal.device_generation)?;
        anyhow::ensure!(
            now < payload.bootstrap.expires_at
                && status.candidate.as_ref() == Some(&command.candidate),
            "pairing candidate expired, changed or unavailable"
        );
        match status.state {
            State::CandidateSigned => {
                return Ok(proposal.clone().with_candidate_pop(
                    status
                        .candidate_pop_signature
                        .ok_or_else(|| anyhow::anyhow!("target signature missing"))?,
                )?);
            }
            State::CandidatePending => {
                crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(2)).await;
                status = station.device_pairing_status(&poll).await?;
            }
            _ => anyhow::bail!("Station did not accept the pairing candidate"),
        }
    }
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
    let subject = super::endpoint_issuance::device_subject(&attestation)?;
    anyhow::ensure!(
        payload.proposal.account_id == active_scope.authority
            && payload.proposal.issuer_device_id == authorizing_device
            && payload.proposal.endpoint_subject == subject
            && payload.proposal.device_generation == authorized_device_generation,
        "candidate binding mismatch"
    );
    let http = api.sdk_http_client()?;
    let authority =
        crate::identity::account_auth::AuthorityResolver::discover(api.base_url().as_str()).await?;
    let gate = http.with_account_gate(&authority.gate_account_base_url)?;
    let proof = collect_target_proof(&gate, &http, payload).await?;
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
        account_generation_cert: None,
        expires_at: Some(cert.expires_at),
        endpoint_capability_cert: Some(cert),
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
    Ok(outcome)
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
    let digest = &pairing.transcript_digest;
    let confirmation = pairing
        .confirmation
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing locally confirmed pairing candidate"))?;
    confirmation.verify()?;
    outcome.validate()?;
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(attestation)?;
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
        .endpoint_capability_cert
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing accepted pairing certificate"))?;
    let frozen = &confirmation.proposal;
    anyhow::ensure!(
        cert.account_id == frozen.account_id
            && cert.device_generation == frozen.device_generation
            && cert.delegation_depth == frozen.delegation_depth
            && cert.issuer_device_id == frozen.issuer_device_id
            && cert.endpoint_subject == frozen.endpoint_subject
            && cert.not_before == frozen.not_before
            && cert.expires_at == frozen.expires_at
            && cert.candidate_pop_signature == confirmation.candidate_pop_signature,
        "accepted device differs from the locally confirmed candidate"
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
}
