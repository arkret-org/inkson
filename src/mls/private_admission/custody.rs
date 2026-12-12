//! Private delivery to C and the designated executor precedes membership publication.
use arkret_sdk::JoinDelegationAcknowledgement as Ack;
use arkret_wire::{
    EventAdmissionSubmission, MembershipCompensationAction, MembershipCompensationDelegation,
    MembershipCompensationDelegationCore, MembershipCompensationDelegationRef, ProtocolSignature,
};

use super::*;

/// Private import format accepted by the Station operator's mls-join command.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    submission: EventAdmissionSubmission,
    author_public_key_base64url: Base64UrlString,
}

pub async fn delegate(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event: &str,
    receipt: &str,
    executor: &str,
) -> anyhow::Result<String> {
    let event: Event = serde_json::from_str(event)?;
    let receipt: Box<MlsJoinAdmissionReceipt> = serde_json::from_str(receipt)?;
    let r = &receipt.commitment.reservation;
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
        "only the original signing device can delegate"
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
    let executor = designated_endpoint(executor, &r.committer)?;
    let executor_station = &executor
        .actor_id
        .as_account_id()
        .context("expected an executor device")?
        .station_id;
    let local = local(scope)?;
    let key = slot("author-delegation", &receipt)?;
    if let Some(saved) = read::<Delivery>(&local, &key)? {
        ensure!(
            saved
                .submission
                .membership_compensation_delegation
                .as_ref()
                .is_some_and(|d| d.core.executor_id == executor.actor_id
                    && &d.core.executor_service_id == executor_station
                    && d.core.verification_method == executor.verification_method),
            "another executor already holds this reservation"
        );
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let now = crate::clock::now_utc();
    let core = MembershipCompensationDelegationCore {
        admission_id: r.admission_id.parse()?,
        join_event_ref: event.event_id.clone(),
        join_commit_ref: None,
        reservation_digest: Some(arkret_wire::Hash::new(
            arkret_sdk::canonical::canonical_sha256(r)?,
        )?),
        subject_id: r.target.actor_id.clone(),
        executor_id: executor.actor_id.clone(),
        executor_service_id: executor_station.clone(),
        verification_method: executor.verification_method,
        resource_realm_id: event.require_realm_id()?,
        expires_at: r.expires_at,
        action: if author.actor_id == r.target.actor_id {
            MembershipCompensationAction::Leave
        } else {
            MembershipCompensationAction::Remove
        },
    };
    let mut delegation = MembershipCompensationDelegation {
        delegation_id: MembershipCompensationDelegationRef::new(format!(
            "ak:membership_compensation_delegation:{}",
            arkret_sdk::canonical::canonical_sha256(&core)?
        ))
        .map_err(anyhow::Error::msg)?,
        core,
        proof: ProtocolSignature {
            verification_method: author.verification_method,
            created_at: now,
            jws: String::new(),
        },
    };
    delegation.proof.jws = signer.detached_jws_over_payload(&delegation.signing_bytes()?)?;
    let mut submission = EventAdmissionSubmission::new(event);
    submission.mls_join_admission_receipt = Some(receipt);
    submission.membership_compensation_delegation = Some(Box::new(delegation));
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
    let r = &receipt.commitment.reservation;
    let delegation = submission
        .membership_compensation_delegation
        .as_deref()
        .context("missing delegation")?;
    let (me, _) = participant(http, scope).await?;
    ensure!(
        r.realm_id.as_str() == realm
            && delegation.core.executor_id == me.actor_id
            && delegation.core.executor_service_id == scope.authority.station_id
            && delegation.core.verification_method == me.verification_method,
        "private custody names a different executor"
    );
    let local = local(scope)?;
    let lock = super::super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let key = slot("executor", &(&r.issuer_station_id, &r.admission_id))?;
    let ack = Ack::for_original(delegation)?;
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
    Ok(serde_json::to_string_pretty(&ack)?)
}

pub async fn publish(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    json: &str,
    station_ack: &str,
    executor_ack: &str,
) -> anyhow::Result<()> {
    let input: Delivery = serde_json::from_str(json)?;
    let station: Ack = serde_json::from_str(station_ack)?;
    let executor: Ack = serde_json::from_str(executor_ack)?;
    let submission = &input.submission;
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .context("missing receipt")?;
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
    let key = slot("author-delegation", receipt)?;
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
            .open_service_resolution(&receipt.commitment.reservation.issuer_station_id)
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
        arkret_sdk::verify_mls_join_delegation_author(
            submission,
            &public_key,
            crate::clock::now_utc(),
        )?;
        arkret_sdk::confirm_join_delegation_custody(submission, &station, &executor)?;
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
    let result =
        arkret_sdk::submit_reserved_membership(http, &verified, &station, &executor).await?;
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
