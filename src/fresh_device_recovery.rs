//! Durable fresh-device recovery.
//!
//! Fresh-device account recovery is authorized by the accepted PCR policy;
//! the replacement device proves possession of its key in the closed unit.

use arkret_models_crypto::{
    RecoveryBackupUnlocked, RecoveryProofSummary, RecoveryReceipt, RecoveryReceiptOutcome,
    RecoveryReceiptSignatureProof, RecoveryTransactionCreateRequestBody, RecoveryUnit,
    RecoveryWelcomeRealmSummary, SecurityTransaction, SecurityTransactionCreateRequestBody,
};
use arkret_models_identity::RecoveryCompletionGrantRequestBody;
use arkret_wire::{
    BackupSeriesId, Base64UrlString, Did, EventAdmissionSubmission, EventId, Hash, SchemaId,
    TransactionId,
};
use garth::{SecurityTransactionEngine, SecurityTransactionStore, SecurityTransactionTransport};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Default)]
pub struct RecoveryWordsInput {
    words: Zeroizing<String>,
}

impl RecoveryWordsInput {
    pub fn as_str(&self) -> &str {
        self.words.as_str()
    }

    pub fn replace(&mut self, value: impl Into<String>) {
        self.words.zeroize();
        self.words = Zeroizing::new(value.into());
    }

    pub fn normalized(&self) -> Option<Zeroizing<String>> {
        crate::recovery_crypto::normalize_recovery_key_input(self.words.as_str())
            .map(Zeroizing::new)
    }

    pub fn clear(&mut self) {
        self.words.zeroize();
        self.words.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }
}

impl Drop for RecoveryWordsInput {
    fn drop(&mut self) {
        self.words.zeroize();
    }
}

/// Evidence the client requires before presenting a recovered device as
/// usable. The security transaction receipt is authoritative; a local event
/// submission success by itself is deliberately insufficient.
#[derive(Clone, Debug)]
pub struct RecoveryReadinessEvidence {
    pub transaction_id: TransactionId,
    pub terminal_receipt_id: arkret_sdk::ReceiptId,
    pub authorization_event_id: EventId,
}

pub struct RecoveryTerminalObservation {
    pub policy_id: arkret_sdk::PolicyId,
    pub policy_version: u64,
    pub trust_domain: arkret_sdk::TrustDomainId,
    pub proof_summary: RecoveryProofSummary,
    pub backup_classes_unlocked: Vec<RecoveryBackupUnlocked>,
    pub welcome_count: u64,
    pub welcome_realm_summary: Option<Vec<RecoveryWelcomeRealmSummary>>,
    pub started_at: arkret_canonical::Timestamp,
    pub completed_at: arkret_canonical::Timestamp,
}

/// Sign the one self-free R after local work and both producer Events are frozen.
/// Its native predecessor is already accepted; future Commit IDs never enter R.
pub fn sign_recovery_create(
    session: &arkret_sdk::RecoverySession,
    transaction_id: TransactionId,
    receipt_id: arkret_sdk::ReceiptId,
    recovery_unit: RecoveryUnit,
    observation: RecoveryTerminalObservation,
    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<RecoveryTransactionCreateRequestBody> {
    session.validate_shape()?;
    let public_key = signer
        .public_key_multibase()
        .ok_or_else(|| anyhow::anyhow!("replacement signer has no Ed25519 key"))?;
    anyhow::ensure!(
        signer.device_id() == Some(session.requesting_device_id.as_str())
            && session.requesting_device_public_key_did.as_str() == format!("did:key:{public_key}"),
        "Recovery signer differs from the verified Session candidate"
    );
    let signer_did = Did::new(signer.signer_did().to_owned())?;
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(&signer_did)? == session.account_id.principal_id,
        "Recovery signer controls another Account"
    );
    let mut receipt = RecoveryReceipt {
        extensions: Default::default(),
        schema: SchemaId::RECOVERY_RECEIPT_V1.to_owned(),
        receipt_id,
        transaction_id,
        account_id: session.account_id.clone(),
        expires_at: session.expires_at,
        recovery_session_id: session.recovery_session_id.clone(),
        session_grant_ref: session.session_grant_ref.clone(),
        session_grant_cnf_jkt: session.session_grant_cnf_jkt.clone(),
        policy_id: observation.policy_id,
        policy_revision: observation.policy_version,
        trust_domain: observation.trust_domain,
        new_device_id: session.requesting_device_id.clone(),
        identity_model: session.identity_model,
        recovery_authority_kind: arkret_sdk::RecoveryAuthorityKind::PcrPolicy,
        previous_device_generation: session.current_device_generation,
        new_device_generation: session
            .current_device_generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Recovery generation overflow"))?,
        proof_summary: observation.proof_summary,
        recovery_unit,
        unlocked_backups: observation.backup_classes_unlocked,
        welcome_count: observation.welcome_count,
        welcome_realm_summaries: observation.welcome_realm_summary,
        outcome: RecoveryReceiptOutcome::Completed,
        outcome_reason_code: None,
        started_at: observation.started_at,
        completed_at: observation.completed_at,
        signature_proof: RecoveryReceiptSignatureProof {
            verification_method: signer.verification_method_for_principal(&signer_did)?,
            signature_algorithm: "Ed25519".into(),
            signature: Base64UrlString::new(arkret_sdk::base64url_encode([0; 64]))
                .map_err(anyhow::Error::msg)?,
        },
    };
    receipt.validate_for_session(session, receipt.completed_at)?;
    receipt.signature_proof.signature = Base64UrlString::new(arkret_sdk::base64url_encode(
        signer.sign_raw(&receipt.signature_transcript_bytes()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    RecoveryTransactionCreateRequestBody::new(receipt).map_err(Into::into)
}

pub(crate) fn transaction_is_completed(resource: &SecurityTransaction) -> bool {
    match resource {
        SecurityTransaction::Recovery(_) => true,
    }
}

/// Thin UI-facing facade over Garth's byte-identical durable coordinator.
pub struct FreshDeviceRecovery<T, S> {
    engine: SecurityTransactionEngine<T, S>,
}

impl<T, S> FreshDeviceRecovery<T, S>
where
    T: SecurityTransactionTransport,
    S: SecurityTransactionStore,
{
    pub fn new(engine: SecurityTransactionEngine<T, S>) -> Self {
        Self { engine }
    }

    pub async fn freeze_create(
        &self,
        request: RecoveryTransactionCreateRequestBody,
        staged: Option<String>,
        context: &arkret_sdk::ProducerVerificationContext,
    ) -> garth::Result<()> {
        let verified = arkret_sdk::VerifiedSubmission::verify(
            SecurityTransactionCreateRequestBody::Recovery(request),
            |_| Ok(context.clone()),
        )
        .map_err(|e| garth::Error::Protocol(e.to_string()))?;
        self.engine
            .freeze_create(&verified, staged)
            .await
            .map(|_| ())
    }

    pub async fn create_or_resume(
        &self,
        request: RecoveryTransactionCreateRequestBody,
        encrypted_staged_material_ref: Option<String>,
        context: &arkret_sdk::ProducerVerificationContext,
    ) -> garth::Result<SecurityTransaction> {
        let request = arkret_sdk::VerifiedSubmission::verify(
            SecurityTransactionCreateRequestBody::Recovery(request),
            |_| Ok(context.clone()),
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        self.engine
            .create_or_resume(&request, encrypted_staged_material_ref)
            .await
    }

    pub async fn refresh(
        &self,
        transaction_id: &TransactionId,
    ) -> garth::Result<SecurityTransaction> {
        self.engine.refresh(transaction_id).await
    }

    pub async fn retry_byte_identical_pending(
        &self,
        transaction_id: &TransactionId,
    ) -> garth::Result<Option<SecurityTransaction>> {
        self.engine.retry_pending(transaction_id).await
    }

    /// The AA fetches C itself. The client supplies its exact persisted R even
    /// when the original successful Station response was lost.
    pub async fn receipt_for_completion(
        &self,
        transaction_id: &TransactionId,
    ) -> anyhow::Result<RecoveryReceipt> {
        let local = self
            .engine
            .local_state(transaction_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Recovery has no durable signed request"))?;
        let request: SecurityTransactionCreateRequestBody =
            serde_json::from_slice(&local.canonical_create_request)?;
        anyhow::ensure!(
            arkret_sdk::canonical::canonical_json_bytes(&request)?
                == local.canonical_create_request,
            "stored Recovery request is not canonical"
        );
        let SecurityTransactionCreateRequestBody::Recovery(request) = request;
        request.validate()?;
        anyhow::ensure!(
            request.recovery_receipt.transaction_id == *transaction_id,
            "stored Recovery changed transaction identity"
        );
        if let Some(observed) = local.last_observed_resource.as_ref() {
            let SecurityTransaction::Recovery(completed) = observed;
            completed.validate_for_request(&request)?;
        }
        Ok(request.recovery_receipt)
    }

    pub async fn build_completion_grant_issuance(
        &self,
        transaction_id: &TransactionId,
        initial_session: arkret_sdk::InitialSessionGrantIntent,
        accepted_device_possession_proof: arkret_wire::AcceptedDeviceIssuePossessionProof,
    ) -> anyhow::Result<RecoveryCompletionGrantRequestBody> {
        let receipt = self.receipt_for_completion(transaction_id).await?;
        let request = RecoveryCompletionGrantRequestBody::new(
            receipt.transaction_id.clone(),
            receipt.receipt_digest()?,
            initial_session,
            accepted_device_possession_proof,
        )?;
        self.engine
            .freeze_recovery_completion_request(&request)
            .await
            .map_err(Into::into)
    }

    pub async fn renew_completion_after_issuer_expiry(
        &self,
        rejected: &RecoveryCompletionGrantRequestBody,
        fresh: &RecoveryCompletionGrantRequestBody,
        status: u16,
        problem: &arkret_wire::Problem,
    ) -> anyhow::Result<RecoveryCompletionGrantRequestBody> {
        self.engine
            .renew_recovery_completion_request(rejected, fresh, status, problem)
            .await
            .map_err(Into::into)
    }

    pub async fn local_state(
        &self,
        transaction_id: &TransactionId,
    ) -> garth::Result<Option<garth::DurableSecurityTransaction>> {
        self.engine.local_state(transaction_id).await
    }
}
