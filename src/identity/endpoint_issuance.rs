//! The pending transcript is not authority. Only a fresh, locally verified
//! human endpoint may countersign after the candidate has proved possession.
use anyhow::{Result, anyhow, ensure};
use arkret_canonical::Timestamp;
use arkret_signatures::endpoint_auth::candidate::{
    EndpointCapabilityCandidateProof as Proof, EndpointCapabilityProposal as Proposal,
};
use arkret_wire::{AccountId, Base64UrlString, EndpointCapabilityCert, EndpointSubject};
use jiff::SignedDuration;

fn issuer(
    account: &AccountId,
    subject: EndpointSubject,
    at: Timestamp,
) -> Result<(Proposal, Base64UrlString)> {
    let scope = crate::secure_key_store::active_device_seed_scope().ok_or_else(|| {
        anyhow!(
            "No approved issuing device is active. Use an eligible device or recover the account."
        )
    })?;
    ensure!(
        account == &scope.authority,
        "the issuing device belongs to a different account"
    );
    let device = scope.device_id;
    let auth = super::device_directory::cached_device_authorize_event_id(
        &account.to_string(),
        device.as_str(),
    )
    .ok_or_else(|| anyhow!("Refresh this device’s authorization before issuing."))?;
    let entry = garth::endpoint_auth::retained_directory_device(
        crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        account,
        &device,
        &auth,
        arkret_canonical::Timestamp::now(),
    )?;
    let anchor = &entry
        .bundle
        .generation_entries
        .last()
        .ok_or_else(|| anyhow!("missing user authorization anchor"))?
        .certificate;
    let path = &entry.bundle.capability_certificates;
    ensure!(
        path.len() < 2,
        "A second-level device cannot approve another endpoint. Use the anchor device or a first-level device, or recover your account."
    );
    let end = at
        + jiff::SignedDuration::from_hours(
            (if matches!(subject, EndpointSubject::EphemeralSession { .. }) {
                1
            } else {
                90
            }) * 24,
        );
    let (key, expires_at) = if let Some(parent) = path.last() {
        ensure!(at >= parent.not_before, "issuer not yet valid");
        (
            parent.endpoint_subject.signing_key().clone(),
            parent.expires_at.min(end),
        )
    } else {
        ensure!(at >= anchor.issued_at, "anchor not yet valid");
        (anchor.anchor_signing_key.clone(), end)
    };
    let proposal = Proposal {
        account_id: account.clone(),
        device_generation: anchor.device_generation,
        issuer_device_id: device,
        delegation_depth: path.len() as u64 + 1,
        endpoint_subject: subject,
        not_before: at,
        expires_at,
    };
    proposal.signing_input()?;
    Ok((proposal, key))
}

pub(crate) fn propose(account: &AccountId, subject: EndpointSubject) -> Result<Proposal> {
    Ok(issuer(account, subject, crate::clock::now_utc_canonical())?.0)
}

pub(crate) async fn issue(
    http: &arkret_sdk::http_client::Client,
    account: &AccountId,
    subject: EndpointSubject,
    frozen: &Proposal,
    proof: Proof,
) -> Result<EndpointCapabilityCert> {
    ensure!(
        frozen.account_id == *account && frozen.endpoint_subject == subject,
        "target or authorization scope changed"
    );
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    ensure!(fence.belongs_to_account(account), "issuer account changed");
    let epoch = super::device_directory::cache_epoch();
    let directory =
        crate::transport::keys::query_keys(http, account, frozen.issuer_device_id.as_str()).await?;
    super::device_directory::cache_accepted_device_evidence_from_outcome(
        epoch,
        &directory,
        account,
        frozen.issuer_device_id.as_str(),
    )
    .ok_or_else(|| anyhow!("issuing authority unavailable"))?;
    let (current, key) = issuer(account, subject, frozen.not_before)?;
    ensure!(&current == frozen, "issuer, generation or validity changed");
    let now = arkret_canonical::Timestamp::now();
    frozen.validate_exchange(now, current.device_generation)?;
    let input = proof.issuer_signing_input(frozen, now)?;
    fence.check()?;
    let signer = &fence.signer;
    ensure!(
        signer.device_id() == Some(frozen.issuer_device_id.as_str())
            && signer.public_key_base64url().as_deref() == Some(key.as_str()),
        "issuing key changed"
    );
    let signature = Base64UrlString::new(arkret_sdk::base64url_encode(signer.sign_raw(&input)?))
        .map_err(anyhow::Error::msg)?;
    Ok(proof.finish(frozen, now, &key, signature)?)
}

pub(crate) fn device_subject(
    target: &arkret_sdk::DevicePairingTargetProof,
) -> Result<EndpointSubject> {
    arkret_signatures::device_pairing::verify_device_pairing_target_proof(target)?;
    let ed = arkret_sdk::decode_ed25519_multibase(
        target
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| anyhow!("expected device key"))?,
    )?;
    let hpke = arkret_sdk::canonical::decode_multibase_base58btc(target.hpke_key.as_str())?;
    ensure!(
        hpke.len() == 34 && hpke[..2] == [0xec, 1],
        "expected X25519 public key"
    );
    let algorithms = target
        .algorithms
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    Ok(EndpointSubject::HumanDevice {
        device_id: target.device_id.clone(),
        signing_key: Base64UrlString::new(arkret_sdk::base64url_encode(ed))
            .map_err(anyhow::Error::msg)?,
        hpke_key: Base64UrlString::new(arkret_sdk::base64url_encode(&hpke[2..]))
            .map_err(anyhow::Error::msg)?,
        algorithms,
    })
}

pub(crate) async fn answer(
    target: &arkret_sdk::DevicePairingTargetProof,
    proposal: Proposal,
) -> Result<Proof> {
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let minimum =
        garth::endpoint_auth::highest_generation(store.as_ref(), &target.account_id).await?;
    let subject = device_subject(target)?;
    let now = arkret_canonical::Timestamp::now();
    proposal.validate_exchange(now, minimum)?;
    ensure!(
        proposal.account_id == target.account_id
            && proposal.endpoint_subject == subject
            && proposal.not_before >= target.context().issued_at,
        "candidate proposal does not match this pending device"
    );
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("pending signer is unavailable"))?;
    ensure!(
        signer.device_id() == Some(target.device_id.as_str())
            && signer.public_key_base64url().as_deref() == Some(subject.signing_key().as_str()),
        "candidate device changed"
    );
    let signature = Base64UrlString::new(arkret_sdk::base64url_encode(
        signer.sign_raw(&proposal.signing_input()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    Ok(proposal.with_candidate_pop(signature)?)
}

pub(crate) async fn reconfirm_holder(
    station: &str,
    account: &AccountId,
    device: &arkret_wire::DeviceId,
    seed: &[u8; 32],
) -> Result<()> {
    use arkret_signatures::endpoint_auth::reconfirmation::sign_exchange;
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let (subject, _) =
        garth::endpoint_auth::prior_device_subject(store.as_ref(), account, device).await?;
    let http = crate::transport::TransportClient::unauthenticated(station)?.sdk_http_client()?;
    let request = |proof| -> Result<_> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|error| anyhow!("nonce: {error}"))?;
        Ok(sign_exchange(
            account.clone(),
            subject.clone(),
            crate::clock::now_utc_canonical(),
            arkret_sdk::base64url_encode(nonce),
            proof,
            seed,
        )?)
    };
    let pending = http
        .exchange_endpoint_reconfirmation(&request(None)?)
        .await?;
    garth::endpoint_auth::pin_reconfirmation(
        store.as_ref(),
        account,
        device,
        &pending,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    let proposal: Proposal = pending.candidate.clone().into();
    let proof =
        arkret_signatures::endpoint_auth::sign_endpoint_input(&proposal.signing_input()?, seed)?;
    if let Some(existing) = pending.candidate_pop_signature {
        ensure!(proof == existing, "holder signature changed");
        return Ok(());
    }
    let signed = http
        .exchange_endpoint_reconfirmation(&request(Some((
            pending.candidate_digest.clone(),
            proof.clone(),
        )))?)
        .await?;
    ensure!(
        signed.candidate == pending.candidate
            && signed.current_endpoint_auth_bundle == pending.current_endpoint_auth_bundle
            && signed.candidate_pop_signature == Some(proof),
        "holder confirmation was replaced"
    );
    garth::endpoint_auth::pin_reconfirmation(
        store.as_ref(),
        account,
        device,
        &signed,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    Ok(())
}

/// A freshly recovered issuer need not have cached another device before
/// recovery. Resolve its exact previous authorization through the bound PCR.
async fn prior_authorization(
    http: &arkret_sdk::http_client::Client,
    account: &AccountId,
    device: &arkret_wire::DeviceId,
    expected: &arkret_sdk::EventId,
) -> Result<(EndpointSubject, u64)> {
    use arkret_models_identity::{DeviceSummaryStatus, DeviceSummaryVerificationState};
    let source = crate::transport::own_station_results::client_for_http(http).await?;
    ensure!(
        source.session()?.account_id() == account,
        "wrong issuer account"
    );
    let directory = crate::transport::keys::list_devices(http).await?;
    let mut matches = directory
        .devices
        .iter()
        .filter(|row| &row.device_id == device);
    let row = matches
        .next()
        .ok_or_else(|| anyhow!("survivor no longer listed"))?;
    row.validate()?;
    ensure!(
        directory.principal_id == account.principal_id
            && matches.next().is_none()
            && row.status == DeviceSummaryStatus::GenerationFenced
            && row.verification_state == DeviceSummaryVerificationState::Stale
            && row.authorized_event_ref.as_ref() == Some(expected)
            && row.revoked_at.is_none(),
        "selected prior authorization is no longer eligible"
    );
    let principal = source.current_principal(account).await?;
    let pcr =
        garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal).await?;
    ensure!(pcr.account()? == account, "PCR changed");
    let accepted = pcr.read_original(expected).await?;
    let event = &accepted.full()?.event;
    ensure!(
        &event.event_id == expected
            && event.actor_id == arkret_sdk::ActorId::account(account.clone())
            && event.executed_by.is_none()
            && event.realm_id().as_ref() == Some(pcr.realm()?),
        "historical device authorization source mismatch"
    );
    let payload = arkret_sdk::DeviceAuthorizePayload::try_from(event)
        .map_err(|error| anyhow!(error.to_string()))?;
    ensure!(
        &payload.device_id == device,
        "historical authorization describes another device"
    );
    arkret_signatures::verify_device_authorize_possession(&payload, account)?;
    let subject = if let Some(cert) = &payload.account_generation_cert {
        ensure!(
            &cert.account_id == account,
            "previous anchor belongs to another account"
        );
        EndpointSubject::HumanDevice {
            device_id: cert.anchor_device_id.clone(),
            signing_key: cert.anchor_signing_key.clone(),
            hpke_key: cert.anchor_hpke_key.clone(),
            algorithms: cert.anchor_algorithms.clone(),
        }
    } else {
        let cert = payload
            .endpoint_capability_cert
            .as_ref()
            .ok_or_else(|| anyhow!("prior authority unavailable"))?;
        ensure!(
            &cert.account_id == account,
            "previous device belongs to another account"
        );
        cert.endpoint_subject.clone()
    };
    source.check_session()?;
    Ok((subject, payload.authorized_device_generation))
}

pub(crate) async fn reconfirm_device(
    api: &crate::transport::TransportClient,
    account: &AccountId,
    device: &arkret_wire::DeviceId,
    expected: &arkret_sdk::EventId,
) -> Result<()> {
    use arkret_sdk::{
        DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
        NonEmptyString, SignatureMaterial,
    };
    let http = api.sdk_http_client()?;
    let (subject, old_generation) = prior_authorization(&http, account, device, expected).await?;

    let (frozen, proof) =
        gather_reconfirmation(&http, account, subject.clone(), old_generation).await?;
    let (still_authorized, generation) =
        prior_authorization(&http, account, device, expected).await?;
    ensure!(
        generation == old_generation && still_authorized == subject,
        "previous authorization changed"
    );
    let cert = issue(&http, account, subject.clone(), &frozen, proof).await?;
    let EndpointSubject::HumanDevice {
        device_id,
        signing_key,
        hpke_key,
        algorithms,
    } = subject
    else {
        anyhow::bail!("expected human device")
    };
    let encode = |prefix: [u8; 2], value: &Base64UrlString| -> Result<String> {
        let mut bytes = prefix.to_vec();
        bytes.extend(arkret_sdk::canonical::base64url_decode(value.as_str())?);
        Ok(arkret_sdk::canonical::encode_multibase_base58btc(bytes))
    };
    let payload = DeviceAuthorizePayload {
        device_id,
        device_public_key_did: arkret_wire::DidKey::new(format!(
            "did:key:{}",
            encode([0xed, 1], &signing_key)?
        ))
        .map_err(anyhow::Error::msg)?,
        hpke_key: NonEmptyString::new(encode([0xec, 1], &hpke_key)?).map_err(anyhow::Error::msg)?,
        algorithms: algorithms
            .into_iter()
            .map(NonEmptyString::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)?,
        device_key_algorithm: NonEmptyString::new("Ed25519".to_owned())
            .map_err(anyhow::Error::msg)?,
        authorized_by: DeviceOrPrincipalRef::DeviceId(cert.issuer_device_id.clone()),
        scopes: None,
        not_before: cert.not_before,
        expires_at: Some(cert.expires_at),
        authorization_binding_kind: DeviceAuthorizationBindingKind::Reconfirmation,
        authorized_device_generation: cert.device_generation,
        device_signature: SignatureMaterial::NonEmptyString(
            NonEmptyString::new(cert.candidate_pop_signature.to_string())
                .map_err(anyhow::Error::msg)?,
        ),
        endpoint_capability_cert: Some(cert),
        account_generation_cert: None,
        recovery_session_id: None,
        pairing_challenge_transcript_digest: None,
        pairing_proof_context: None,
        applet_id: None,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
    };
    payload
        .validate_wire_constraints()
        .map_err(anyhow::Error::msg)?;
    let realm =
        crate::identity::principal_control::resolve_accepted(&http, &account.principal_id).await?;
    let signer =
        crate::event_signer::active_signer().ok_or_else(|| anyhow!("signer unavailable"))?;
    ensure!(
        signer.device_id() == Some(frozen.issuer_device_id.as_str())
            && arkret_sdk::project_did_to_core_id(&arkret_sdk::Did::new(
                signer.signer_did().to_owned()
            )?)? == account.principal_id,
        "issuer changed"
    );
    let operation = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::DeviceAuthorize,
    >(realm.as_str(), signer.signer_did(), payload)
    .created_at(frozen.not_before)
    .build_sdk_event("inkson-reconfirmation")?;
    let progress = api.event_submitter()?.submit_sdk_event(&operation).await?;
    ensure!(
        progress.commit.is_some(),
        "device authorization not committed ({:?})",
        progress.status
    );
    Ok(())
}

pub(crate) async fn gather_reconfirmation(
    http: &arkret_sdk::http_client::Client,
    account: &AccountId,
    subject: EndpointSubject,
    old_generation: u64,
) -> Result<(Proposal, Proof)> {
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let local = crate::secure_key_store::UserLocalStore::new(
        account.clone(),
        crate::secure_key_store::active_device_seed_scope()
            .ok_or_else(|| anyhow!("issuer unavailable"))?
            .device_id,
    )?;
    let key = format!(
        "endpoint-reconfirmation.{}",
        arkret_sdk::canonical::canonical_sha256(&subject)?
    );
    let current = propose(account, subject.clone())?;
    ensure!(
        current.device_generation > old_generation,
        "device not eligible for generation reconfirmation"
    );
    let frozen = match local
        .load_secret(store.as_ref(), &key)?
        .map(|s| serde_json::from_str::<Proposal>(&s))
        .transpose()?
    {
        Some(prior)
            if prior.not_before + SignedDuration::from_secs(900)
                >= arkret_canonical::Timestamp::now()
                && prior.expires_at > arkret_canonical::Timestamp::now() =>
        {
            ensure!(
                prior.account_id == *account
                    && prior.endpoint_subject == subject
                    && prior.device_generation == current.device_generation
                    && prior.issuer_device_id == current.issuer_device_id,
                "conflicting pending confirmation"
            );
            prior
        }
        _ => {
            local
                .save_secret_durable(store.as_ref(), &key, &serde_json::to_string(&current)?)
                .await?;
            current
        }
    };

    let command = arkret_wire::EndpointReconfirmationRegisterRequestBody {
        candidate: frozen.clone().into(),
    };
    let proof = loop {
        frozen.validate_exchange(arkret_canonical::Timestamp::now(), old_generation + 1)?;
        let response = http.register_endpoint_reconfirmation(&command).await?;
        garth::endpoint_auth::verify_registered_reconfirmation(
            store.as_ref(),
            account,
            &response,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
        ensure!(
            response.candidate == command.candidate,
            "survivor confirmation changed"
        );
        if let Some(pop) = response.candidate_pop_signature {
            break frozen.clone().with_candidate_pop(pop)?;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(2)).await;
    };
    Ok((frozen, proof))
}
