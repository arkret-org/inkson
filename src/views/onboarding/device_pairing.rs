//! Pairing a second device into an account that already exists.
//!
//! The staging half mints the handoff token and deep link; the polling half
//! reads the authorized pairing status back. Both are network commands the
//! device-setup screen calls, not view state.
//!
//! The authenticated candidate signs its exact device material before creation.
//! Only a verified ready-for-claim receipt may be handed to an approving device.

#[derive(Clone, Debug)]
pub(super) struct DeviceSetupPairingRequest {
    pub(super) request_id: arkret_sdk::DevicePairingRequestId,
    pub(super) pairing_code: arkret_sdk::DevicePairingCode,
    pub(super) device_id: arkret_sdk::DeviceId,
    pub(super) deep_link: String,
    pub(super) target_proof: arkret_sdk::DevicePairingTargetProof,
    pub(super) candidate_pop: arkret_sdk::DevicePairingCandidatePop,
    #[allow(dead_code)]
    pub(super) expires_at: arkret_canonical::Timestamp,
}

pub(super) fn device_pairing_handoff_token(
    request_id: &arkret_sdk::DevicePairingRequestId,
    pairing_code: &arkret_sdk::DevicePairingCode,
) -> anyhow::Result<String> {
    Ok(arkret_sdk::base64url_encode(
        arkret_sdk::canonical::canonical_json_bytes(&serde_json::json!({
            "r": request_id,
            "c": pairing_code,
        }))?,
    ))
}

pub(super) fn device_pairing_deep_link(
    base_url: &str,
    token: &str,
    target_proof: &arkret_sdk::DevicePairingTargetProof,
    candidate_pop: &arkret_sdk::DevicePairingCandidatePop,
) -> anyhow::Result<String> {
    let proof =
        arkret_sdk::base64url_encode(arkret_sdk::canonical::canonical_json_bytes(target_proof)?);
    let pop =
        arkret_sdk::base64url_encode(arkret_sdk::canonical::canonical_json_bytes(candidate_pop)?);
    Ok(format!(
        "{}/_arkret/open/device-pairings/resolve#token={token}&proof={proof}&pop={pop}",
        base_url.trim_end_matches('/'),
    ))
}

pub(super) async fn stage_device_setup_pairing(
    handoff: &crate::state::PendingAccountHandoff,
) -> anyhow::Result<DeviceSetupPairingRequest> {
    let principal_id = handoff
        .bound_principal_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("bound account principal is missing"))?;
    let station_id = handoff.audience_id.clone();
    let authority = arkret_sdk::AccountId::new(principal_id.clone(), station_id);
    let handoff_device = arkret_sdk::DeviceId::new(handoff.device_id.clone())?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let user_store =
        crate::secure_key_store::UserLocalStore::new(authority.clone(), handoff_device.clone())?;
    let retained = user_store
        .load_device_id(secure_store.as_ref())?
        .zip(user_store.load_signing_seed(secure_store.as_ref())?);
    let (target_device, signing_seed) = if let Some((device, material)) = retained {
        (device, material.seed)
    } else {
        let pending_store = crate::secure_key_store::PendingLocalStore::new(handoff_device.clone());
        pending_store.activate();
        let material = pending_store
            .create_fresh_signing_seed_durable(secure_store.as_ref())
            .await?;
        (handoff_device, material.seed)
    };
    crate::event_signer::activate_device_signer_from_seed_for_device(
        signing_seed,
        Some(secure_store.as_ref()),
        Some(target_device.as_str()),
    )?;
    let signer = crate::event_signer::bind_active_signer_device_id(target_device.as_str())?
        .ok_or_else(|| anyhow::anyhow!("the target device signer is unavailable"))?;
    let public_key = signer
        .public_key_base64url()
        .ok_or_else(|| anyhow::anyhow!("the target device key cannot be exported"))?;
    let mut client_nonce_bytes = [0_u8; 16];
    getrandom::fill(&mut client_nonce_bytes)
        .map_err(|error| anyhow::anyhow!("generate device-pairing nonce: {error}"))?;
    let client_nonce =
        arkret_sdk::DevicePairingNonce::new(arkret_sdk::base64url_encode(client_nonce_bytes))
            .map_err(anyhow::Error::msg)?;
    let http = crate::identity::account_auth::account_handoff_client(handoff)?;
    let onboarding = http.auth_account_onboarding_state().await?;
    let retained_floor =
        garth::endpoint_auth::highest_generation(secure_store.as_ref(), &authority)
            .await
            .unwrap_or(1);
    let device_generation = crate::identity::device_pairing::extract_onboarding_device_generation(
        &authority,
        &onboarding,
        retained_floor,
    )?;
    let issued_at =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let target_proof = crate::identity::device_pairing::sign_target_proof(
        &signer,
        &authority,
        &target_device,
        arkret_sdk::PairingProofContext {
            gate_audience_uri: http.base_url().origin().ascii_serialization(),
            client_nonce: client_nonce.clone(),
            issued_at,
        },
    )
    .await?;
    let candidate_pop = crate::identity::device_pairing::sign_candidate_pop(
        &signer,
        &target_proof,
        device_generation,
        issued_at,
    )?;
    let stage_body = arkret_sdk::DevicePairingCreateRequestBody {
        device_id: target_device.clone(),
        hpke_key: target_proof.hpke_key.clone(),
        algorithms: target_proof.algorithms.clone(),
        target_proof: target_proof.clone(),
        candidate_pop: candidate_pop.clone(),
        new_device_public_key: arkret_sdk::PublicKey {
            kty: arkret_sdk::NonEmptyString::new("OKP".to_owned()).map_err(anyhow::Error::msg)?,
            device_id: target_device.clone(),
            algorithm: arkret_sdk::NonEmptyString::new("Ed25519".to_owned())
                .map_err(anyhow::Error::msg)?,
            key: arkret_sdk::Base64UrlString::new(public_key.to_owned())
                .map_err(anyhow::Error::msg)?,
            key_digest: None,
        },
        client_nonce: client_nonce.clone(),
        display_name: Some(
            arkret_sdk::NonEmptyString::new("New browser".to_owned())
                .map_err(anyhow::Error::msg)?,
        ),
        device_metadata: Some(arkret_sdk::DeviceMetadata {
            platform: Some(
                arkret_sdk::NonEmptyString::new("browser".to_owned())
                    .map_err(anyhow::Error::msg)?,
            ),
            ..Default::default()
        }),
    };
    let stage = http
        .device_pairing_create(
            &stage_body,
            &crate::identity::device_pairing::exchange_key(&stage_body)?,
        )
        .await?;
    anyhow::ensure!(
        stage.state == arkret_sdk::DevicePairingState::ReadyForClaim,
        "pairing is not ready for claim"
    );
    let challenge =
        arkret_sdk::signatures::device_pairing::ServerDevicePairingChallenge::from_create(
            &stage_body,
            &stage,
        );
    let (_, transcript_digest) =
        arkret_sdk::signatures::device_pairing::server_device_pairing_transcript(
            &stage_body.new_device_public_key,
            &challenge,
        )?;
    arkret_sdk::signatures::device_pairing::verify_server_device_pairing_target_proof(
        &stage_body.new_device_public_key,
        &challenge,
        &authority,
        &target_proof,
        arkret_canonical::Timestamp::now(),
    )?;
    let token =
        device_pairing_handoff_token(&stage.device_pairing_request_id, &stage.pairing_code)?;
    let deep_link =
        device_pairing_deep_link(&handoff.station_url, &token, &target_proof, &candidate_pop)?;
    let principal_did = handoff
        .bound_principal_did
        .clone()
        .ok_or_else(|| anyhow::anyhow!("bound account principal DID is missing"))?;
    let pending_store = crate::secure_key_store::PendingLocalStore::new(target_device.clone());
    crate::identity::device_pairing::persist_pending_device_pairing_verification(
        &pending_store,
        secure_store.as_ref(),
        &crate::identity::device_pairing::PendingDevicePairingVerification {
            principal_did,
            transcript_digest,
            account_id: authority,
            request_id: stage.device_pairing_request_id.clone(),
            pairing_code: stage.pairing_code.clone(),
            device_id: target_device.clone(),
            target_proof: target_proof.clone(),
            candidate_pop: candidate_pop.clone(),
        },
    )
    .await?;
    Ok(DeviceSetupPairingRequest {
        request_id: stage.device_pairing_request_id,
        expires_at: stage.expires_at,
        pairing_code: stage.pairing_code,
        device_id: target_device,
        deep_link,
        target_proof,
        candidate_pop,
    })
}

pub(super) async fn check_device_setup_pairing(
    handoff: &crate::state::PendingAccountHandoff,
    request: &DeviceSetupPairingRequest,
) -> anyhow::Result<arkret_sdk::DevicePairingState> {
    let http = crate::transport::TransportClient::unauthenticated(&handoff.station_url)?
        .sdk_http_client()?;
    let outcome = http
        .device_pairing_status(&arkret_sdk::DevicePairingStatusRequestBody {
            device_pairing_request_id: request.request_id.clone(),
            pairing_code: request.pairing_code.clone(),
        })
        .await?;
    if outcome.state != arkret_sdk::DevicePairingState::Authorized {
        return Ok(outcome.state);
    }
    arkret_sdk::signatures::device_pairing::verify_device_pairing_target_proof(
        &request.target_proof,
    )?;
    arkret_sdk::signatures::device_pairing::verify_device_pairing_candidate_pop(
        &request.candidate_pop,
    )?;
    let status_device = outcome
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("authorized pairing status omitted device_id"))?;
    if status_device != &request.device_id || status_device != &request.target_proof.device_id {
        anyhow::bail!("authorized pairing status names another target device");
    }
    if outcome.authorized_event_ref.is_none() {
        anyhow::bail!("authorized pairing status omitted authorized_event_ref");
    }
    Ok(outcome.state)
}
