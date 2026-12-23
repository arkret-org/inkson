//! Publication of the signed original and the one-use reservation.
use arkret_wire::EventAdmissionSubmission;

use super::*;

pub async fn publish(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    original: &str,
    receipt: &str,
) -> anyhow::Result<()> {
    let event: Event = serde_json::from_str(original)?;
    let receipt: Box<MlsJoinAdmissionReceipt> = serde_json::from_str(receipt)?;
    let r = &receipt.reservation;
    r.verify_member_event(&event)?;
    ensure!(
        r.realm_id.as_str() == realm
            && r.post_join_claim_max_count == Some(1)
            && receipt.commitment.claim_attestation.is_none()
            && r.committer
                .actor_id
                .as_account_id()
                .is_some_and(|a| a.station_id == r.issuer_station_id),
        "incorrect Realm, issuer or reservation branch"
    );
    let (author, signer) = participant(http, scope).await?;
    let proof = event
        .producer_proof
        .as_ref()
        .context("missing membership proof")?;
    ensure!(
        event.actor_id == author.actor_id
            && event.actor_id.as_account_id() == Some(&scope.authority),
        "different membership author"
    );
    let issuer = if r.issuer_station_id == scope.authority.station_id {
        http.open_service_resolution(&r.issuer_station_id).await?
    } else {
        // The home Station only serves its own resolution. The receipt's kid
        // locates the issuer but cannot supply its verification key.
        let did = arkret_sdk::verification_method_did(receipt.receipt.signature.kid.as_str())?;
        ensure!(
            arkret_sdk::project_did_to_core_id(&did)? == r.issuer_station_id,
            "receipt key locator differs from the issuing Station"
        );
        http.resolve_service_from_did(&did, arkret_sdk::ServiceKind::Station)
            .await?
    };
    arkret_sdk::verify_mls_join_receipt_signature(&receipt, &issuer)?;
    let producer = event
        .account_device_producer()?
        .context("missing original device")?;
    ensure!(
        producer.account_id == scope.authority,
        "different device owner"
    );
    let public = if proof.verification_method == author.verification_method {
        arkret_sdk::canonical::base64url_decode(
            signer
                .public_key_base64url()
                .context("author public key unavailable")?,
        )?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid author key"))?
    } else {
        authorized_device_key(
            http,
            &producer.account_id,
            &producer.device_id,
            &proof.verification_method,
            event.created_at,
            None,
        )
        .await?
    };
    let mut submission = EventAdmissionSubmission::new(event);
    submission.mls_join_admission_receipt = Some(receipt);
    submit(http, scope, submission, public).await
}

async fn submit(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    submission: EventAdmissionSubmission,
    public_key: [u8; 32],
) -> anyhow::Result<()> {
    let event = &submission.event;
    let method = &event
        .producer_proof
        .as_ref()
        .context("missing producer proof")?
        .verification_method;
    let context = arkret_sdk::ProducerVerificationContext {
        actor: event.actor_id.clone(),
        verification_method: method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_vec(),
        },
        digest_suite: event.event_id.digest_suite_code().digest_suite(),
    };
    let verified = arkret_sdk::VerifiedSubmission::verify(submission, |_| Ok(context.clone()))?;
    let result = arkret_sdk::submit_reserved_membership(
        http,
        &verified,
        &public_key,
        crate::clock::now_utc(),
    )
    .await?;
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = result else {
        anyhow::bail!("membership was rejected")
    };
    let source = verified.wire();
    ensure!(
        commit.event_ref == source.event.event_id
            && commit.stream_ref
                == (arkret_wire::StreamRef::Realm {
                    realm_id: source.event.require_realm_id()?
                }),
        "accepted commit does not bind this membership"
    );
    super::complete_original(scope, &source.event).await
}
