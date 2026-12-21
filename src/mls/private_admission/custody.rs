//! Private G-escrowed MLS join timeout compensation (`ak.mls_join_timeout_compensation.v1`).
use arkret_wire::{EventAdmissionSubmission, KeyPackageClaimAttestation, StreamCommit};
use garth::mls::timeout_compensation;
use garth::mls::timeout_compensation::verify_allocation;

use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompensationInput {
    join_commit_id: StreamCommitId,
    claim_attestation: KeyPackageClaimAttestation,
    group_info: Base64UrlString,
    tree: Base64UrlString,
    next_epoch: u64,
}

impl CompensationInput {
    fn leaf(&self) -> anyhow::Result<u32> {
        Ok(timeout_compensation::candidate_leaf(
            &self.claim_attestation,
            &arkret_sdk::canonical::base64url_decode(self.group_info.as_str())?,
            &arkret_sdk::canonical::base64url_decode(self.tree.as_str())?,
            self.next_epoch,
        )?)
    }
}

// Called with the Realm authoring lock held. Rebuilding an unsubmitted MLS
// commit can change its randomness. Recheck its actual leaf on every attempt.
pub(crate) async fn require_escrow(
    scope: &ActiveDeviceSeedScope,
    receipt: &MlsJoinAdmissionReceipt,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    material: &(Vec<u8>, Vec<u8>),
    next_epoch: u64,
) -> anyhow::Result<()> {
    let store = local(scope)?;
    let leaf = timeout_compensation::candidate_leaf(claim, &material.0, &material.1, next_epoch)?;
    let key = slot("pending-claim", receipt)?;
    if let Some(saved) = read::<CompensationInput>(&store, &key)? {
        ensure!(
            saved.join_commit_id == *join
                && saved.leaf()? == leaf
                && saved.claim_attestation == *claim,
            "candidate changed after private handoff"
        );
    } else {
        let encode = |bytes: &[u8]| {
            Base64UrlString::new(arkret_sdk::canonical::base64url_encode(bytes))
                .map_err(anyhow::Error::msg)
        };
        save(
            &store,
            &key,
            &CompensationInput {
                join_commit_id: join.clone(),
                claim_attestation: claim.clone(),
                group_info: encode(&material.0)?,
                tree: encode(&material.1)?,
                next_epoch,
            },
        )
        .await?;
    }
    let delivery = read::<EventAdmissionSubmission>(&store, &slot("confirmed-escrow", receipt)?)?
        .context("waiting for private governance Station escrow")?;
    verify_allocation(
        &delivery,
        receipt,
        join,
        claim,
        leaf,
        crate::clock::now_utc(),
    )?;
    Ok(())
}

pub fn export_claim(
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    receipt_json: &str,
) -> anyhow::Result<String> {
    let receipt: MlsJoinAdmissionReceipt = serde_json::from_str(receipt_json)?;
    ensure!(
        receipt.reservation.realm_id.as_str() == realm,
        "different Realm"
    );
    let data = read::<CompensationInput>(&local(scope)?, &slot("pending-claim", &receipt)?)?
        .context("missing private candidate")?;
    Ok(serde_json::to_string_pretty(&data)?)
}

pub async fn sign_compensation(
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
    let accepted = http.committed_event_get(&event.event_id).await?;
    ensure!(
        accepted.reducer_input() == Some(&event)
            && accepted.commit().event_ref == event.event_id
            && accepted.commit().commit_id == params.join_commit_id
            && accepted.commit().stream_ref
                == (arkret_wire::StreamRef::Realm {
                    realm_id: r.realm_id.clone()
                }),
        "timeout compensation must reference the accepted membership"
    );
    let home = &r
        .target
        .actor_id
        .as_account_id()
        .context("missing target Station")?
        .station_id;
    let history = http.open_service_resolution(home).await?;
    let now = crate::clock::now_utc();
    let leaf = params.leaf()?;
    let mut compensation = timeout_compensation::prepare(
        &receipt,
        &params.join_commit_id,
        &params.claim_attestation,
        &history,
        leaf,
        author.verification_method,
        now,
    )?;
    let key = slot("author-compensation", &receipt)?;
    if let Some(saved) = read::<EventAdmissionSubmission>(&local, &key)? {
        verify_allocation(
            &saved,
            &receipt,
            &params.join_commit_id,
            &params.claim_attestation,
            leaf,
            crate::clock::now_utc(),
        )?;
        ensure!(saved.event == event, "different original");
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let signed = signer.sign_raw(&compensation.signing_bytes()?)?;
    compensation.signature = Base64UrlString::new(arkret_sdk::canonical::base64url_encode(signed))
        .map_err(anyhow::Error::msg)?;
    let mut submission = EventAdmissionSubmission::new(event);
    submission.mls_join_admission_receipt = Some(receipt);
    submission.mls_join_timeout_compensation = Some(Box::new(compensation));
    submission.post_join_claim_attestation = Some(Box::new(params.claim_attestation));
    let public = arkret_sdk::canonical::base64url_decode(
        signer
            .public_key_base64url()
            .context("author public key unavailable")?,
    )?
    .try_into()
    .map_err(|_| anyhow::anyhow!("invalid author key"))?;
    arkret_sdk::verify_mls_join_delegation_author(&submission, &public, now)?;
    save(&local, &key, &submission).await?;
    Ok(serde_json::to_string_pretty(&submission)?)
}

/// First submit the original reservation. A package cannot be claimed before J.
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
    let issuer = http.open_service_resolution(&r.issuer_station_id).await?;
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

/// Explicit operator confirmation after successful private import. The returned
/// J identifies the command result, it is not an independent proof of custody.
pub async fn confirm_escrow(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    escrow_json: &str,
    join_json: &str,
) -> anyhow::Result<()> {
    let submission: EventAdmissionSubmission = serde_json::from_str(escrow_json)?;
    let join: StreamCommit = serde_json::from_str(join_json)?;
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .context("missing receipt")?;
    let event = &submission.event;
    let lock = super::super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let store = local(scope)?;
    let pending = read::<CompensationInput>(&store, &slot("pending-claim", receipt)?)?
        .context("missing private candidate")?;
    let accepted = http.committed_event_get(&event.event_id).await?;
    ensure!(
        receipt.reservation.realm_id.as_str() == realm
            && accepted.commit() == &join
            && accepted.reducer_input() == Some(event)
            && pending.join_commit_id == join.commit_id,
        "different accepted membership"
    );
    verify_allocation(
        &submission,
        receipt,
        &join.commit_id,
        &pending.claim_attestation,
        pending.leaf()?,
        crate::clock::now_utc(),
    )?;
    let producer = event
        .account_device_producer()?
        .context("missing producer")?;
    let proof = event.producer_proof.as_ref().context("missing proof")?;
    let public = authorized_device_key(
        http,
        &producer.account_id,
        &producer.device_id,
        &proof.verification_method,
        event.created_at,
        None,
    )
    .await?;
    arkret_sdk::verify_mls_join_delegation_author(&submission, &public, crate::clock::now_utc())?;
    save(&store, &slot("confirmed-escrow", receipt)?, &submission).await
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::secure_key_store::{DefaultSecureKeyStoreTestGuard, MemorySecureKeyStore};

    #[tokio::test(flavor = "current_thread")]
    async fn pending_claim_export_is_scoped_and_never_confirms_escrow() {
        let _keys = DefaultSecureKeyStoreTestGuard::replace(std::sync::Arc::new(
            MemorySecureKeyStore::new(),
        ));
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let allocation = &fixture["post_join_allocation"];
        let json = allocation["claim"]["mls_join_admission_receipt"].to_string();
        let receipt: MlsJoinAdmissionReceipt = serde_json::from_str(&json).unwrap();
        let realm = receipt.reservation.realm_id.as_str();
        let scope_for = |signer: &MlsJoinSigner| {
            let EndpointId::Device { device_id } = &signer.endpoint else {
                panic!()
            };
            ActiveDeviceSeedScope {
                authority: signer.actor_id.as_account_id().unwrap().clone(),
                device_id: device_id.clone(),
            }
        };
        let owner = scope_for(&receipt.reservation.committer);
        let other = scope_for(&receipt.reservation.target);
        let store = local(&owner).unwrap();
        assert!(export_claim(&owner, realm, &json).is_err());
        let input = serde_json::json!({
            "join_commit_id": allocation["timeout_compensation"]["join_commit_id"],
            "claim_attestation": allocation["claim_outcome"]["claims"][0]["claim_attestation"],
            "group_info": "AQ", "tree": "Ag", "next_epoch": 2
        });
        let mut injected = input.clone();
        injected["allocated_leaf_index"] = 1.into();
        assert!(serde_json::from_value::<CompensationInput>(injected).is_err());
        let pending: CompensationInput = serde_json::from_value(input.clone()).unwrap();
        assert!(pending.leaf().is_err());
        let key = slot("pending-claim", &receipt).unwrap();
        save(&store, &key, &pending).await.unwrap();
        save(&store, &key, &pending).await.unwrap();
        assert!(export_claim(&owner, "other", &json).is_err());
        assert!(export_claim(&other, realm, &json).is_err());
        let output = export_claim(&owner, realm, &json).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap(),
            input
        );
        assert!(
            read::<EventAdmissionSubmission>(&store, &slot("confirmed-escrow", &receipt).unwrap())
                .unwrap()
                .is_none()
        );
    }
}
