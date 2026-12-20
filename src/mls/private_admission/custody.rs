//! Private G-escrowed MLS join timeout compensation (`ak.mls_join_timeout_compensation.v1`).
use arkret_wire::{EventAdmissionSubmission, MlsJoinTimeoutCompensation};

use super::*;

/// Private import format accepted by the Station operator's mls-join command.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    submission: EventAdmissionSubmission,
    author_public_key_base64url: Base64UrlString,
}

/// Inputs for authoring a pre-signed `MlsJoinTimeoutCompensation` over the
/// reserved join coordinate and pre-computed remove proposal/commit digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompensationInput {
    join_commit_id: StreamCommitId,
    allocated_leaf_index: u64,
    keypackage_ref: arkret_wire::Hash,
    claim_id: arkret_wire::KeypackageClaimId,
    remove_proposal_or_commit_digest: arkret_wire::Hash,
}

pub async fn delegate(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event: &str,
    receipt: &str,
    compensation_json: &str,
) -> anyhow::Result<String> {
    let event: Event = serde_json::from_str(event)?;
    let receipt: Box<MlsJoinAdmissionReceipt> = serde_json::from_str(receipt)?;
    let params: CompensationInput = serde_json::from_str(compensation_json)?;
    let r = &receipt.reservation;
    r.verify_member_event(&event)?;
    ensure!(
        r.realm_id.as_str() == realm
            && r.post_join_claim_max_count == Some(1)
            && receipt.commitment.claim_attestation.is_none(),
        "incorrect Realm or receipt branch"
    );
    let lock = super::super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let (author, signer) = participant(http, scope).await?;
    ensure!(
        author.actor_id == event.actor_id
            && event
                .producer_proof
                .as_ref()
                .is_some_and(|proof| proof.verification_method == author.verification_method),
        "only the original signing device can sign join timeout compensation"
    );
    let issuer = &r
        .committer
        .actor_id
        .as_account_id()
        .context("missing committer Station")?
        .station_id;
    ensure!(
        issuer == &r.issuer_station_id,
        "receipt issuer differs from the designated Station"
    );
    let resolution = http.open_service_resolution(issuer).await?;
    arkret_sdk::verify_mls_join_receipt_signature(&receipt, &resolution)?;
    let local = local(scope)?;
    let key = slot("author-compensation", &receipt)?;
    if let Some(saved) = read::<Delivery>(&local, &key)? {
        ensure!(
            saved
                .submission
                .mls_join_timeout_compensation
                .as_ref()
                .is_some_and(|c| c.join_commit_id == params.join_commit_id
                    && c.allocated_leaf_index == params.allocated_leaf_index
                    && c.keypackage_ref == params.keypackage_ref
                    && c.claim_id == params.claim_id
                    && c.remove_proposal_or_commit_digest
                        == params.remove_proposal_or_commit_digest),
            "another timeout compensation already occupies this reservation"
        );
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let now = crate::clock::now_utc();
    let placeholder_sig = Base64UrlString::new(arkret_sdk::canonical::base64url_encode([0u8; 64]))
        .map_err(anyhow::Error::msg)?;
    let mut compensation = MlsJoinTimeoutCompensation {
        realm_id: event.require_realm_id()?,
        join_commit_id: params.join_commit_id,
        allocated_leaf_index: params.allocated_leaf_index,
        keypackage_ref: params.keypackage_ref,
        claim_id: params.claim_id,
        remove_proposal_or_commit_digest: params.remove_proposal_or_commit_digest,
        expires_at: r.expires_at,
        verification_method: author.verification_method,
        signature: placeholder_sig,
    };
    let signed = signer.sign_raw(&compensation.signing_bytes()?)?;
    compensation.signature = Base64UrlString::new(arkret_sdk::canonical::base64url_encode(signed))
        .map_err(anyhow::Error::msg)?;
    let mut submission = EventAdmissionSubmission::new(event);
    submission.mls_join_admission_receipt = Some(receipt);
    submission.mls_join_timeout_compensation = Some(Box::new(compensation));
    let delivery = Delivery {
        submission,
        author_public_key_base64url: Base64UrlString::new(
            signer
                .public_key_base64url()
                .context("author public key unavailable")?,
        )
        .map_err(anyhow::Error::msg)?,
    };
    arkret_sdk::verify_mls_join_delegation_author(
        &delivery.submission,
        &author_key(&delivery)?,
        now,
    )?;
    save(&local, &key, &delivery).await?;
    Ok(serde_json::to_string_pretty(&delivery)?)
}

fn author_key(input: &Delivery) -> anyhow::Result<[u8; 32]> {
    arkret_sdk::canonical::base64url_decode(input.author_public_key_base64url.as_str())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid author verification key"))
}

pub async fn accept(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    json: &str,
) -> anyhow::Result<String> {
    let input: Delivery = serde_json::from_str(json)?;
    let submission = &input.submission;
    submission.validate()?;
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .context("missing receipt")?;
    let r = &receipt.reservation;
    let compensation = submission
        .mls_join_timeout_compensation
        .as_deref()
        .context("missing mls_join_timeout_compensation")?;
    ensure!(
        r.realm_id.as_str() == realm && compensation.realm_id.as_str() == realm,
        "timeout compensation names a different Realm"
    );
    let local = local(scope)?;
    let lock = super::super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let key = slot("escrow", &(&r.issuer_station_id, &r.admission_id))?;
    if let Some(saved) = read::<Delivery>(&local, &key)? {
        ensure!(
            arkret_sdk::canonical::canonical_json_bytes(&saved)?
                == arkret_sdk::canonical::canonical_json_bytes(&input)?,
            "another original occupies this admission"
        );
    } else {
        let issuer = http.open_service_resolution(&r.issuer_station_id).await?;
        arkret_sdk::verify_mls_join_receipt_signature(receipt, &issuer)?;
        r.verify_member_event(&submission.event)?;
        arkret_sdk::verify_mls_join_delegation_author(
            submission,
            &author_key(&input)?,
            crate::clock::now_utc(),
        )?;
        save(&local, &key, &input).await?;
    }
    Ok(serde_json::to_string_pretty(compensation)?)
}

pub async fn publish(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    json: &str,
    _station_ack: &str,
    _executor_ack: &str,
) -> anyhow::Result<()> {
    let input: Delivery = serde_json::from_str(json)?;
    let submission = &input.submission;
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .context("missing receipt")?;
    let _compensation = submission
        .mls_join_timeout_compensation
        .as_deref()
        .context("missing mls_join_timeout_compensation")?;
    let event = &submission.event;
    let (author, _) = participant(http, scope).await?;
    ensure!(
        event.scope_ref.effective_scope_key()? == realm && author.actor_id == event.actor_id,
        "different Realm or membership author"
    );
    let method = &event
        .producer_proof
        .as_ref()
        .context("missing original producer proof")?
        .verification_method;
    let public_key = author_key(&input)?;
    let local = local(scope)?;
    let key = slot("author-compensation", receipt)?;
    let now = crate::clock::now_utc();
    if let Some(saved) = read::<Delivery>(&local, &key)? {
        ensure!(
            arkret_sdk::canonical::canonical_json_bytes(&input)?
                == arkret_sdk::canonical::canonical_json_bytes(&saved)?,
            "different signed submission"
        );
    } else {
        // A replacement device can carry the same original. Authenticate the
        // issuer and original signing device before creating its own local slot.
        let issuer = http
            .open_service_resolution(&receipt.reservation.issuer_station_id)
            .await?;
        arkret_sdk::verify_mls_join_receipt_signature(receipt, &issuer)?;
        let producer = event
            .account_device_producer()?
            .context("missing original account device")?;
        ensure!(
            producer.account_id == scope.authority,
            "different original device owner"
        );
        ensure!(
            authorized_device_key(
                http,
                &producer.account_id,
                &producer.device_id,
                method,
                event.created_at,
                None
            )
            .await?
                == public_key,
            "original does not match the authorized signing device"
        );
        arkret_sdk::verify_mls_join_delegation_author(submission, &public_key, now)?;
        save(&local, &key, &input).await?;
    }
    let context = arkret_sdk::ProducerVerificationContext {
        actor: author.actor_id,
        verification_method: method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_vec(),
        },
        digest_suite: event.event_id.digest_suite_code().digest_suite(),
    };
    let verified =
        arkret_sdk::VerifiedSubmission::verify(input.submission, |_| Ok(context.clone()))?;
    let result = arkret_sdk::submit_reserved_membership(http, &verified, &public_key, now).await?;
    ensure!(
        matches!(
            result,
            arkret_wire::AuthoritySubmitResponseBody::Accepted { .. }
        ),
        "membership was rejected"
    );
    super::complete_original(scope, &verified.wire().event).await?;
    Ok(())
}
