use std::cell::RefCell;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
#[cfg(test)]
use ed25519_dalek::Signature;
#[cfg(test)]
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

use super::required_str_anyhow;

const KEY_BACKUP_UNLOCK_BACKOFF_MAX_ENTRIES: usize = 32;

/// Host receipt for one exact holder-bound request. A saved ciphertext is
/// local material; re-reading it does not consume another server unlock.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredUnlockRequest {
    proof: arkret_sdk::AccountKeyBackupUnlockProof,
    backup: Option<arkret_sdk::KeyBackup>,
}

pub(crate) fn backup_matches_summary(
    backup: &arkret_sdk::KeyBackup,
    summary: &arkret_sdk::KeyBackupSummary,
) -> bool {
    backup.validate().is_ok()
        && backup.backup_id == summary.backup_id
        && backup.actor_id == summary.actor_id
        && backup.device_id == summary.device_id
        && backup.backup_kind == summary.backup_kind
        && backup.backup_version == summary.backup_version.as_str()
        && backup.series_id == summary.series_id
        && backup.series_sequence == summary.series_sequence
        && backup.ciphertext_digest == summary.ciphertext_digest
        // §7.6.1 ordinary device metadata may withhold the item index.
        // Private Agent deposits still require their disclosed exact item.
        && (backup.contents == summary.contents
            || (summary.contents.is_empty()
                && backup.signature_proof.device_id.is_some()
                && backup.signature_proof.agent_authorization_event_ref.is_none()))
        && match (&backup.retention, &summary.retention) {
            (None, None) => true,
            (Some(expected), Some(actual)) => {
                serde_json::to_value(expected).is_ok_and(|value| value.as_object() == Some(actual))
            }
            _ => false,
        }
        && backup.supersedes_id == summary.supersedes_id
        && backup.supersedes_digest == summary.supersedes_digest
        && backup.created_at == summary.created_at
        && backup.updated_at == summary.updated_at
        && backup.expires_at == summary.expires_at
        && backup.encryption.recipient_method == summary.encryption.recipient_method
        && backup.encryption.recipient_key_ref == summary.encryption.recipient_key_ref
}

thread_local! {
    static KEY_BACKUP_UNLOCK_BACKOFFS: RefCell<crate::keyed_cooldown::KeyedCooldown> = const {
        RefCell::new(crate::keyed_cooldown::KeyedCooldown::new(
            KEY_BACKUP_UNLOCK_BACKOFF_MAX_ENTRIES,
        ))
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyBackupUnlockBackoff {
    retry_after_ms: u64,
}

impl KeyBackupUnlockBackoff {
    pub fn retry_after_ms(&self) -> u64 {
        self.retry_after_ms
    }
}

impl fmt::Display for KeyBackupUnlockBackoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "key backup download quota is cooling down; retry after {} ms",
            self.retry_after_ms
        )
    }
}

impl std::error::Error for KeyBackupUnlockBackoff {}

#[cfg(test)]
/// Check a key-backup envelope's `signature_proof.signature` against
/// `verifying_key`, recomputing `canonical_json(envelope without
/// signature_proof.signature)`. SDK validation first enforces the closed transcript
/// shape and all envelope cross-field invariants.
/// Returns `Err` (caller maps to `untrusted_backup_signature`) on any mismatch.
pub fn verify_key_backup_auth_data(
    backup: &arkret_sdk::KeyBackup,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    arkret_crypto::backup::verify_key_backup_signature(verifying_key, backup)
        .map_err(|error| error.to_string())
}

pub fn build_key_backup_unlock_proof(
    backup: &arkret_sdk::KeyBackupSummary,
    principal_id: &str,
    requesting_device_id: &str,
    recovery_session: Option<&arkret_sdk::RecoverySession>,
    challenge: Option<&arkret_sdk::KeysBackupsUnlockChallenge>,
    audience: &str,
    signer: &std::sync::Arc<crate::event_signer::InksonEventSigner>,
) -> anyhow::Result<arkret_sdk::AccountKeyBackupUnlockProof> {
    let account = backup
        .actor_id
        .as_account_id()
        .ok_or_else(|| anyhow::anyhow!("backup owner is not an account"))?
        .clone();
    anyhow::ensure!(
        account.principal_id == crate::mls_api_helpers::principal_core_id(principal_id)?,
        "backup account mismatch"
    );
    let device_id = arkret_sdk::DeviceId::new(requesting_device_id.to_owned())?;
    anyhow::ensure!(
        signer.device_id() == Some(requesting_device_id),
        "unlock signer device mismatch"
    );
    let issued_at = crate::clock::now_utc();
    let (authority, challenge_bytes, expires_at, method, issued_at) =
        if let Some(session) = recovery_session {
            session.validate_shape()?;
            anyhow::ensure!(
                session.state == arkret_sdk::RecoverySessionState::Verified
                    && session.expires_at > issued_at
                    && session.account_id == account
                    && session.requesting_device_id == device_id,
                "recovery unlock session is not current"
            );
            let multibase = signer
                .public_key_multibase()
                .ok_or_else(|| anyhow::anyhow!("replacement device identity key missing"))?;
            let did = format!("did:key:{multibase}");
            anyhow::ensure!(
                session.requesting_device_public_key_did.as_str() == did,
                "unlock signer differs from frozen replacement identity"
            );
            (
                arkret_sdk::KeyBackupUnlockAuthority::RecoverySession {
                    recovery_session_id: session.recovery_session_id.clone(),
                },
                session.challenge.clone(),
                session.expires_at,
                format!("{did}#{multibase}"),
                issued_at,
            )
        } else {
            let challenge = challenge
                .ok_or_else(|| anyhow::anyhow!("server-issued unlock challenge is required"))?;
            challenge.validate_at(issued_at)?;
            anyhow::ensure!(
                challenge.account_id == account
                    && challenge.requesting_device_id == device_id
                    && challenge.backup_id == backup.backup_id
                    && challenge.series_id == backup.series_id
                    && challenge.ciphertext_digest == backup.ciphertext_digest
                    && challenge.audience.as_str() == audience
                    && challenge.service_id == account.station_id
                    && challenge.content_history.is_none()
                    && challenge.operation
                        == arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1
                    && arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge
                        .accepts_at(challenge.issued_at, issued_at)
                    && challenge.expires_at > issued_at,
                "server unlock challenge binding mismatch"
            );
            (
                arkret_sdk::KeyBackupUnlockAuthority::CurrentDevice {
                    challenge_token: challenge.challenge_token.clone(),
                },
                challenge.challenge.clone(),
                challenge.expires_at,
                signer.verification_method().to_owned(),
                challenge.issued_at,
            )
        };
    let mut proof = arkret_sdk::AccountKeyBackupUnlockProof {
        schema: arkret_sdk::AccountKeyBackupUnlockProof::SCHEMA.to_owned(),
        authority,
        account_id: account.clone(),
        content_history: None,
        requesting_device_id: device_id,
        backup_id: backup.backup_id.clone(),
        backup_kind: backup.backup_kind,
        series_id: backup.series_id.clone(),
        ciphertext_digest: backup.ciphertext_digest.clone(),
        challenge: challenge_bytes,
        service_id: account.station_id,
        audience: arkret_sdk::NonEmptyString::new(audience.to_owned())
            .map_err(anyhow::Error::msg)?,
        issued_at,
        expires_at,
        signature_proof: arkret_sdk::KeyBackupUnlockSignatureProof {
            verification_method: arkret_sdk::DidUrl::new(method).map_err(anyhow::Error::msg)?,
            signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
            // The signature is excluded from the canonical transcript. A
            // schema-shaped placeholder lets the current closed public type
            // produce those bytes before the exact signature is attached.
            signature: arkret_sdk::Base64UrlString::new(B64.encode([0u8; 64]))
                .map_err(anyhow::Error::msg)?,
        },
    };
    let signature = signer.sign_raw(&proof.signing_payload_bytes()?)?;
    proof.signature_proof.signature =
        arkret_sdk::Base64UrlString::new(B64.encode(signature)).map_err(anyhow::Error::msg)?;
    proof.validate()?;
    if recovery_session.is_none() {
        proof.validate_for_challenge(
            challenge.ok_or_else(|| anyhow::anyhow!("server challenge missing"))?,
        )?;
    }
    Ok(proof)
}

/// Frozen expected anchors verified against a server-issued
/// `KeysBackupsDeleteChallenge` before signing any 4-branch
/// `HighRiskAuthorityProof` (`0803` / `key-management.md` §7.8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedDeleteChallengeAnchors {
    pub account_id: arkret_sdk::AccountId,
    pub audience: String,
    pub tail_backup_id: arkret_sdk::BackupId,
    pub policy_authority_commit_ref: Option<arkret_wire::StreamCommitId>,
    pub root_authority_commit_ref: arkret_wire::StreamCommitId,
    pub active_series_id: arkret_sdk::BackupSeriesId,
    pub series_pointer_revision: u64,
    pub series_tail_mutation_revision: u64,
}

/// Signing material for one branch of the 4-branch `HighRiskAuthorityProof`
/// online backup-tail deletion contract (`0803`).
pub enum KeyBackupDeleteProofSigner<'a> {
    RecoveryUnlock {
        verification_method: arkret_sdk::DidUrl,
        signing_key: &'a ed25519_dalek::SigningKey,
    },
    DidRoot {
        verification_method: arkret_sdk::DidUrl,
        signing_key: &'a ed25519_dalek::SigningKey,
    },
    DeviceQuorum {
        min_device_count: u32,
        devices: &'a [(
            arkret_sdk::DeviceId,
            arkret_sdk::DidUrl,
            &'a ed25519_dalek::SigningKey,
        )],
    },
    TrustedRecoveryService {
        recovery_service_id: arkret_sdk::DidCoreId,
        initiating_device_method: arkret_sdk::DidUrl,
        initiating_device_key: &'a ed25519_dalek::SigningKey,
        recovery_service_method: arkret_sdk::DidUrl,
        recovery_service_key: &'a ed25519_dalek::SigningKey,
    },
}

fn sign_delete_leaf_proof(
    challenge: &arkret_sdk::KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    verification_method: arkret_sdk::DidUrl,
    created_at: arkret_canonical::Timestamp,
    signing_key: &ed25519_dalek::SigningKey,
) -> anyhow::Result<arkret_wire::PayloadProof> {
    use ed25519_dalek::Signer as _;
    let (payload_digest, binding_bytes) =
        challenge.delete_proof_binding_bytes(transcript, &verification_method, created_at)?;
    let sig = signing_key.sign(&binding_bytes);
    let proof = arkret_wire::PayloadProof {
        verification_method,
        payload_digest: Some(payload_digest),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(B64.encode(sig.to_bytes())),
    };
    proof.validate()?;
    Ok(proof)
}

/// Validate all 6 frozen anchors on `KeysBackupsDeleteChallenge` and construct
/// a branch-bound 4-branch `HighRiskAuthorityProof` (`KeysBackupsEraseRequestBody::Package`)
/// using `KeysBackupsDeleteChallenge::delete_proof_binding_bytes`.
pub fn build_key_backup_delete_request(
    challenge: &arkret_sdk::KeysBackupsDeleteChallenge,
    expected: &ExpectedDeleteChallengeAnchors,
    request_id: arkret_sdk::RequestId,
    reason: Option<arkret_wire::AuditReasonText>,
    created_at: arkret_canonical::Timestamp,
    branch: KeyBackupDeleteProofSigner<'_>,
) -> anyhow::Result<arkret_models_crypto::KeysBackupsEraseRequestBody> {
    challenge.validate_at(created_at)?;
    anyhow::ensure!(
        challenge.request_id == request_id
            && challenge.operation
                == arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1
            && challenge.account_id == expected.account_id
            && challenge.service_id == expected.account_id.station_id
            && challenge.audience.as_str() == expected.audience
            && challenge.backup_id == expected.tail_backup_id
            && challenge.tail_backup_id == expected.tail_backup_id
            && challenge.policy_authority_commit_ref == expected.policy_authority_commit_ref
            && challenge.root_authority_commit_ref == expected.root_authority_commit_ref
            && challenge.active_series_id == expected.active_series_id
            && challenge.series_pointer_revision == expected.series_pointer_revision
            && challenge.series_tail_mutation_revision == expected.series_tail_mutation_revision,
        "backup delete challenge frozen anchor mismatch"
    );
    let reason_str = reason.as_ref().map(|r| r.as_str());
    let proof = match branch {
        KeyBackupDeleteProofSigner::RecoveryUnlock {
            verification_method,
            signing_key,
        } => {
            let transcript = challenge.delete_intent_transcript_for_recovery_unlock(reason_str);
            let leaf = sign_delete_leaf_proof(
                challenge,
                &transcript,
                verification_method,
                created_at,
                signing_key,
            )?;
            arkret_models_crypto::HighRiskAuthorityProof::RecoveryUnlock(
                arkret_models_crypto::HighRiskRecoveryUnlockProofBody {
                    kind: arkret_models_crypto::RecoveryUnlockProofKind::RecoveryUnlock,
                    proof: leaf,
                },
            )
        }
        KeyBackupDeleteProofSigner::DidRoot {
            verification_method,
            signing_key,
        } => {
            let transcript = challenge.delete_intent_transcript_for_did_root(reason_str);
            let leaf = sign_delete_leaf_proof(
                challenge,
                &transcript,
                verification_method,
                created_at,
                signing_key,
            )?;
            arkret_models_crypto::HighRiskAuthorityProof::DidRoot(
                arkret_models_crypto::HighRiskDidRootProofBody {
                    kind: arkret_models_crypto::DidRootProofKind::DidRoot,
                    proof: leaf,
                },
            )
        }
        KeyBackupDeleteProofSigner::DeviceQuorum {
            min_device_count,
            devices,
        } => {
            anyhow::ensure!(
                min_device_count >= 2 && devices.len() >= min_device_count as usize,
                "device_quorum delete proof requires at least min_device_count >= 2 signers"
            );
            let transcript =
                challenge.delete_intent_transcript_for_device_quorum(reason_str, min_device_count);
            let mut signatures = Vec::with_capacity(devices.len());
            for (device_id, method, key) in devices {
                let leaf = sign_delete_leaf_proof(
                    challenge,
                    &transcript,
                    method.clone(),
                    created_at,
                    key,
                )?;
                signatures.push(arkret_models_crypto::HighRiskDeviceQuorumSignature {
                    device_id: device_id.clone(),
                    proof: leaf,
                });
            }
            arkret_models_crypto::HighRiskAuthorityProof::DeviceQuorum(
                arkret_models_crypto::HighRiskDeviceQuorumProofBody {
                    kind: arkret_models_crypto::DeviceQuorumProofKind::DeviceQuorum,
                    min_device_count,
                    signatures,
                },
            )
        }
        KeyBackupDeleteProofSigner::TrustedRecoveryService {
            recovery_service_id,
            initiating_device_method,
            initiating_device_key,
            recovery_service_method,
            recovery_service_key,
        } => {
            let transcript = challenge.delete_intent_transcript_for_trusted_recovery_service(
                reason_str,
                &recovery_service_id,
            );
            let initiating_device_proof = sign_delete_leaf_proof(
                challenge,
                &transcript,
                initiating_device_method,
                created_at,
                initiating_device_key,
            )?;
            let recovery_service_proof = sign_delete_leaf_proof(
                challenge,
                &transcript,
                recovery_service_method,
                created_at,
                recovery_service_key,
            )?;
            arkret_models_crypto::HighRiskAuthorityProof::TrustedRecoveryService(
                arkret_models_crypto::HighRiskTrustedRecoveryServiceProofBody {
                    kind: arkret_models_crypto::TrustedRecoveryServiceProofKind::TrustedRecoveryService,
                    recovery_service_id,
                    initiating_device_proof,
                    recovery_service_proof,
                },
            )
        }
    };
    let expected_digest = challenge.delete_intent_digest_for_proof(reason_str, &proof)?;
    match &proof {
        arkret_models_crypto::HighRiskAuthorityProof::RecoveryUnlock(b) => {
            anyhow::ensure!(b.proof.payload_digest.as_ref() == Some(&expected_digest));
        }
        arkret_models_crypto::HighRiskAuthorityProof::DidRoot(b) => {
            anyhow::ensure!(b.proof.payload_digest.as_ref() == Some(&expected_digest));
        }
        arkret_models_crypto::HighRiskAuthorityProof::DeviceQuorum(b) => {
            anyhow::ensure!(
                b.signatures
                    .iter()
                    .all(|s| s.proof.payload_digest.as_ref() == Some(&expected_digest))
            );
        }
        arkret_models_crypto::HighRiskAuthorityProof::TrustedRecoveryService(b) => {
            anyhow::ensure!(
                b.initiating_device_proof.payload_digest.as_ref() == Some(&expected_digest)
                    && b.recovery_service_proof.payload_digest.as_ref() == Some(&expected_digest)
            );
        }
    }
    let body = arkret_models_crypto::KeysBackupsEraseRequestBody::Package {
        backup_id: challenge.backup_id.clone(),
        request_id,
        challenge_token: challenge.challenge_token.clone(),
        reason,
        proof,
    };
    body.validate()?;
    Ok(body)
}

pub async fn fetch_key_backup_with_device_unlock_proof(
    api: &crate::transport::TransportClient,
    backup_metadata: &Value,
    principal_id: &str,
    requesting_device_id: &str,
    signer: Option<&std::sync::Arc<crate::event_signer::InksonEventSigner>>,
) -> anyhow::Result<Value> {
    fetch_key_backup_with_unlock_proof(
        api,
        backup_metadata,
        principal_id,
        requesting_device_id,
        None,
        signer,
    )
    .await
}

fn key_backup_unlock_retry_delay(error: &anyhow::Error) -> Option<std::time::Duration> {
    let delay = error
        .downcast_ref::<KeyBackupUnlockBackoff>()
        .map(KeyBackupUnlockBackoff::retry_after_ms)
        .or_else(|| crate::api_error::rate_limited_retry_after(error))?;
    Some(std::time::Duration::from_millis(delay))
}

pub(crate) async fn retry_key_backup_unlock<T, E, F, R, W, S>(
    mut fetch: F,
    mut wait: W,
    error_ref: fn(&E) -> &anyhow::Error,
) -> Result<T, E>
where
    F: FnMut() -> R,
    R: std::future::Future<Output = Result<T, E>>,
    W: FnMut(std::time::Duration) -> S,
    S: std::future::Future<Output = ()>,
{
    let mut backoff = arkret_retry::RetrySchedule::arkret_default();
    let started = web_time::Instant::now();
    loop {
        let error = match fetch().await {
            Ok(body) => return Ok(body),
            Err(error) => error,
        };
        let Some(delay) = key_backup_unlock_retry_delay(error_ref(&error)) else {
            return Err(error);
        };
        if backoff.exhausted() {
            return Err(error);
        }
        let delay = backoff.next_delay_with_hint(Some(delay));
        if delay > arkret_retry::SPEC_RETRY_WINDOW.saturating_sub(started.elapsed()) {
            return Err(error);
        }
        wait(delay).await;
    }
}

/// Wait only on a download's typed unlock rate limit, before an uploader
/// generates or submits a successor. The underlying fetch retains the exact
/// holder-bound proof and verified ciphertext receipt across these attempts.
pub(crate) async fn fetch_key_backup_with_device_unlock_proof_retrying(
    api: &crate::transport::TransportClient,
    backup_metadata: &Value,
    principal_id: &str,
    requesting_device_id: &str,
    signer: Option<&std::sync::Arc<crate::event_signer::InksonEventSigner>>,
) -> anyhow::Result<Value> {
    retry_key_backup_unlock(
        || {
            fetch_key_backup_with_device_unlock_proof(
                api,
                backup_metadata,
                principal_id,
                requesting_device_id,
                signer,
            )
        },
        crate::runtime_helpers::sleep_for,
        |error| error,
    )
    .await
}

pub async fn fetch_key_backup_with_recovery_session_unlock_proof(
    api: &crate::transport::TransportClient,
    backup_metadata: &Value,
    principal_id: &str,
    requesting_device_id: &str,
    recovery_session: &arkret_sdk::RecoverySession,
) -> anyhow::Result<Value> {
    recovery_session.validate_shape()?;
    if recovery_session.account_id.principal_id.as_str() != principal_id
        || recovery_session.requesting_device_id.as_str() != requesting_device_id
        || !matches!(
            recovery_session.state,
            arkret_sdk::RecoverySessionState::Verified
        )
    {
        anyhow::bail!("key backup unlock recovery session binding mismatch");
    }
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("replacement device identity signer is required"))?;
    fetch_key_backup_with_unlock_proof(
        api,
        backup_metadata,
        principal_id,
        requesting_device_id,
        Some(recovery_session),
        Some(&signer),
    )
    .await
}

async fn fetch_key_backup_with_unlock_proof(
    api: &crate::transport::TransportClient,
    backup_metadata: &Value,
    principal_id: &str,
    requesting_device_id: &str,
    recovery_session: Option<&arkret_sdk::RecoverySession>,
    signer: Option<&std::sync::Arc<crate::event_signer::InksonEventSigner>>,
) -> anyhow::Result<Value> {
    let backoff_scope = key_backup_unlock_backoff_scope(api, principal_id)?;
    let request_key = unlock_request_storage_key(
        api,
        backup_metadata,
        principal_id,
        requesting_device_id,
        recovery_session.map(|session| session.recovery_session_id.as_str()),
    )?;
    let summary = serde_json::from_value::<arkret_sdk::KeyBackupSummary>(backup_metadata.clone())?;
    let backup_id = summary.backup_id.to_string();
    let audience = api
        .endpoint("_arkret/self/keys/backups")?
        .origin()
        .ascii_serialization();
    let request_lock = unlock_request_lock(&request_key)?;
    let _guard = request_lock.lock().await;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let stored = load_unlock_request(secure_store.as_ref(), &request_key)?;
    if let Some(backup) = stored.as_ref().and_then(|stored| stored.backup.as_ref()) {
        anyhow::ensure!(
            backup_matches_summary(backup, &summary),
            "saved unlock result differs from current metadata"
        );
        return Ok(serde_json::to_value(backup)?);
    }
    if let Some(retry_after_ms) = key_backup_unlock_backoff_remaining_ms(&backoff_scope) {
        return Err(KeyBackupUnlockBackoff { retry_after_ms }.into());
    }
    let proof = if let Some(stored) = stored {
        stored.proof
    } else {
        let issued = if recovery_session.is_none() {
            let request = arkret_sdk::KeysBackupsIssueUnlockChallengeRequestBody {
                content_history: None,
                request_id: arkret_sdk::RequestId::new(format!(
                    "ak:request:{}",
                    crate::operation::uuid_v7()
                ))
                .map_err(anyhow::Error::msg)?,
            };
            Some(
                api.sdk_http_client()?
                    .issue_key_backup_unlock_challenge(&summary.backup_id, &request)
                    .await?,
            )
        } else {
            None
        };
        let proof = build_key_backup_unlock_proof(
            &summary,
            principal_id,
            requesting_device_id,
            recovery_session,
            issued.as_ref(),
            &audience,
            signer.ok_or_else(|| anyhow::anyhow!("unlock identity signer missing"))?,
        )?;
        // Persist the exact signed request before the first send so process restart
        // and a lost response cannot re-sign an already-consumed recovery allowance.
        store_unlock_request(secure_store.as_ref(), &request_key, &proof, None).await?;
        proof
    };
    let backup = match api
        .get_key_backup_with_unlock_proof(&backup_id, &proof)
        .await
    {
        Ok(backup) => backup,
        Err(error) => {
            // A terminal rejection of an expired ordinary challenge permits a new
            // issuance on the next user retry. Transport uncertainty retains the
            // exact request, as does every recovery-session allowance.
            if recovery_session.is_none()
                && proof.expires_at <= crate::clock::now_utc()
                && crate::api_error::api_error_status_and_envelope(&error)
                    .is_some_and(|(status, _)| status == reqwest::StatusCode::CONFLICT)
            {
                secure_store.delete_secret(&request_key)?;
            }
            if let Some(retry_after_ms) = crate::api_error::rate_limited_retry_after(&error) {
                note_key_backup_unlock_backoff(&backoff_scope, retry_after_ms);
            }
            return Err(error);
        }
    };
    anyhow::ensure!(
        backup_matches_summary(&backup, &summary),
        "unlock result differs from current metadata"
    );
    store_unlock_request(secure_store.as_ref(), &request_key, &proof, Some(&backup)).await?;
    // Callers fold the full backup envelope through lenient `Value` accessors;
    // serialize the typed `KeyBackup` back to its wire JSON.
    let backup = serde_json::to_value(&backup)?;
    Ok(backup)
}

fn key_backup_unlock_backoff_scope(
    api: &crate::transport::TransportClient,
    principal_id: &str,
) -> anyhow::Result<String> {
    let endpoint = api.endpoint("_arkret/self/keys/backups")?;
    Ok(format!(
        "{}|principal={}",
        endpoint.as_str(),
        principal_id.trim()
    ))
}

fn key_backup_unlock_backoff_remaining_ms(scope: &str) -> Option<u64> {
    let now_ms = crate::clock::now_unix_ms();
    KEY_BACKUP_UNLOCK_BACKOFFS.with(|backoffs| backoffs.borrow_mut().remaining_ms(scope, now_ms))
}

fn note_key_backup_unlock_backoff(scope: &str, retry_after_ms: u64) {
    let delay = retry_after_ms.max(1_000);
    let until_ms = crate::clock::now_unix_ms().saturating_add(delay);
    KEY_BACKUP_UNLOCK_BACKOFFS.with(|backoffs| backoffs.borrow_mut().note_until(scope, until_ms));
}

fn unlock_request_storage_key(
    api: &crate::transport::TransportClient,
    backup_metadata: &Value,
    principal_id: &str,
    requesting_device_id: &str,
    recovery_session_id: Option<&str>,
) -> anyhow::Result<String> {
    let endpoint = api.endpoint("_arkret/self/keys/backups")?;
    let backup_id = required_str_anyhow(backup_metadata, "backup_id")?;
    let backup_kind = required_str_anyhow(backup_metadata, "backup_kind")?;
    let series_id = required_str_anyhow(backup_metadata, "series_id")?;
    let ciphertext_digest = required_str_anyhow(backup_metadata, "ciphertext_digest")?;
    let holder_scope = if recovery_session_id.is_some() {
        String::new()
    } else {
        arkret_sdk::canonical::sha256_digest(api.context().credential.as_bytes())
    };
    let scope = format!(
        "{}|principal={}|device={}|recovery_session={}|holder={holder_scope}|backup={backup_id}|class={backup_kind}|series={series_id}|digest={ciphertext_digest}",
        endpoint.as_str(),
        principal_id.trim(),
        requesting_device_id.trim(),
        recovery_session_id.unwrap_or("none")
    );
    let summary: arkret_sdk::KeyBackupSummary = serde_json::from_value(backup_metadata.clone())?;
    let account = summary
        .actor_id
        .as_account_id()
        .ok_or_else(|| anyhow::anyhow!("backup owner is not an account"))?;
    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.clone(),
        arkret_sdk::DeviceId::new(requesting_device_id.to_owned())?,
    )?;
    Ok(user_store.secret_key(&format!(
        "key_backup.unlock_request.v1.{}",
        arkret_sdk::canonical::sha256_digest(scope.as_bytes())
    )))
}

fn unlock_request_lock(key: &str) -> anyhow::Result<std::sync::Arc<tokio::sync::Mutex<()>>> {
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    type Locks = std::collections::BTreeMap<String, Weak<tokio::sync::Mutex<()>>>;
    static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(Locks::new()))
        .lock()
        .map_err(|_| anyhow::anyhow!("unlock request lock registry is poisoned"))?;
    locks.retain(|_, value| value.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.to_owned(), Arc::downgrade(&lock));
    Ok(lock)
}

fn load_unlock_request(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    key: &str,
) -> anyhow::Result<Option<StoredUnlockRequest>> {
    store
        .get_secret(key)?
        .map(|value| serde_json::from_str(&value).map_err(anyhow::Error::from))
        .transpose()
}
async fn store_unlock_request(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    key: &str,
    proof: &arkret_sdk::AccountKeyBackupUnlockProof,
    backup: Option<&arkret_sdk::KeyBackup>,
) -> anyhow::Result<()> {
    store
        .store_secret_durable(
            key,
            &serde_json::to_string(&StoredUnlockRequest {
                proof: proof.clone(),
                backup: backup.cloned(),
            })?,
        )
        .await?;
    Ok(())
}

#[cfg(test)]
fn clear_key_backup_unlock_memory() {
    KEY_BACKUP_UNLOCK_BACKOFFS.with(|backoffs| backoffs.borrow_mut().clear());
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    fn cached_body() -> arkret_sdk::KeyBackup {
        let mut value = crate::test_support::key_backup_envelope_fixture(
            0,
            "ak:backup_series:0196419b-0000-7000-8000-000000000010",
            "private_account_state",
            "secret_storage_key",
        );
        value["encryption"]["recipient_key_ref"] = json!("local-test-key");
        let body: arkret_sdk::KeyBackup = serde_json::from_value(value).unwrap();
        body.validate().unwrap();
        body
    }

    #[test]
    fn cached_ciphertext_requires_the_same_complete_metadata_binding() {
        let body = cached_body();
        let summary =
            crate::test_support::key_backup_summary_fixture(&serde_json::to_value(&body).unwrap());
        assert!(backup_matches_summary(&body, &summary));
        let mut changed = summary.clone();
        changed.ciphertext_digest =
            arkret_sdk::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        assert!(!backup_matches_summary(&body, &changed));
        let mut changed = summary.clone();
        changed.actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        ));
        assert!(!backup_matches_summary(&body, &changed));
        let mut changed = summary.clone();
        changed.contents.clear();
        assert!(backup_matches_summary(&body, &changed));
        changed.ciphertext_digest =
            arkret_sdk::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        assert!(!backup_matches_summary(&body, &changed));
        let mut changed = summary.clone();
        changed.contents[0].secret_id = Some("different_secret".into());
        assert!(!backup_matches_summary(&body, &changed));
        let mut changed = summary.clone();
        changed.retention = Some(serde_json::Map::new());
        assert!(!backup_matches_summary(&body, &changed));
        let mut changed = summary;
        changed.series_sequence += 1;
        assert!(!backup_matches_summary(&body, &changed));
    }

    #[tokio::test]
    async fn unlock_proof_auth_data_matches_sdk_schema_and_survives_retry() {
        let signer = Arc::new(crate::event_signer::build_ed25519_device_signer(
            [11u8; 32],
            "did:web:alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000003",
        ));
        let backup = arkret_sdk::KeyBackupSummary {
            backup_id: arkret_sdk::BackupId::new("ak:backup:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
            actor_id: crate::mls_api_helpers::local_account_actor_id("did:web:alice.example")
                .unwrap(),
            device_id: None,
            backup_kind: arkret_sdk::BackupKind::SecretStorage,
            backup_version: arkret_sdk::NonEmptyString::new("kb_1").unwrap(),
            supersedes_id: None,
            supersedes_digest: None,
            created_at: arkret_canonical::Timestamp::now(),
            updated_at: None,
            expires_at: None,
            retention: None,
            ciphertext_digest: arkret_sdk::Hash::new(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap(),
            encryption: arkret_sdk::KeyBackupSummaryEncryption {
                recipient_method: arkret_sdk::KeyBackupRecipientMethod::SecretStorageKey,
                recipient_key_ref: Some("mls_group_secrets_backup_key".to_owned()),
            },
            series_id: arkret_sdk::BackupSeriesId::new(
                "ak:backup_series:0196419b-0000-7000-8000-000000000002",
            )
            .unwrap(),
            series_sequence: 0,
            contents: vec![
                serde_json::from_value(
                    serde_json::json!({"item_kind":"recovery_key_share","secret_id":"share"}),
                )
                .unwrap(),
            ],
            replaced_by_backup_id: None,
        };

        let account = backup.actor_id.as_account_id().unwrap().clone();
        let now = crate::clock::now_utc_canonical();
        let challenge = arkret_sdk::KeysBackupsUnlockChallenge {
            content_history: None,
            challenge_token: arkret_sdk::Base64UrlString::new("A".repeat(22)).unwrap(),
            challenge: arkret_sdk::Base64UrlString::new("A".repeat(43)).unwrap(),
            operation: "ak.self.keys.backup.command.unlock.v1".to_owned(),
            account_id: account.clone(),
            requesting_device_id: arkret_sdk::DeviceId::new(
                "ak:device:0196419b-0000-7000-8000-000000000003",
            )
            .unwrap(),
            backup_id: backup.backup_id.clone(),
            series_id: backup.series_id.clone(),
            ciphertext_digest: backup.ciphertext_digest.clone(),
            audience: arkret_sdk::NonEmptyString::new("https://station.example").unwrap(),
            service_id: account.station_id,
            request_id: arkret_sdk::RequestId::new(
                "ak:request:01964137-0000-7000-8000-000000000002",
            )
            .unwrap(),
            issued_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(300),
        };
        let proof = build_key_backup_unlock_proof(
            &backup,
            "did:web:alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000003",
            None,
            Some(&challenge),
            "https://station.example",
            &signer,
        )
        .unwrap();
        proof.validate().expect("unlock proof validates");
        let signature = Signature::from_slice(
            &B64.decode(proof.signature_proof.signature.as_str())
                .unwrap(),
        )
        .unwrap();
        ed25519_dalek::SigningKey::from_bytes(&[11u8; 32])
            .verifying_key()
            .verify_strict(&proof.signing_payload_bytes().unwrap(), &signature)
            .unwrap();

        let store = crate::secure_key_store::MemorySecureKeyStore::default();
        store_unlock_request(&store, "scoped-unlock-request", &proof, None)
            .await
            .unwrap();
        let replay = load_unlock_request(&store, "scoped-unlock-request")
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&proof).unwrap(),
            serde_json::to_vec(&replay.proof).unwrap()
        );
        assert!(
            load_unlock_request(&store, "other-account-request")
                .unwrap()
                .is_none()
        );
        let mut body = cached_body();
        body.backup_id = proof.backup_id.clone();
        body.series_id = proof.series_id.clone();
        store_unlock_request(&store, "scoped-unlock-request", &proof, Some(&body))
            .await
            .unwrap();
        let receipt = load_unlock_request(&store, "scoped-unlock-request")
            .unwrap()
            .unwrap();
        assert_eq!(receipt.backup, Some(body));
        assert_eq!(
            serde_json::to_vec(&receipt.proof).unwrap(),
            serde_json::to_vec(&proof).unwrap()
        );
        let proof_value = serde_json::to_value(&proof).unwrap();
        assert!(proof_value["signature_proof"].get("device_id").is_none());
        assert_eq!(proof_value["kind"], "current_device");
        assert!(proof_value.get("recovery_session_id").is_none());
        assert!(proof_value.get("proof_digest").is_none());
        let decoded: arkret_sdk::AccountKeyBackupUnlockProof =
            serde_json::from_value(proof_value).unwrap();
        assert_eq!(
            decoded.signing_payload_bytes().unwrap(),
            proof.signing_payload_bytes().unwrap()
        );
    }

    #[test]
    fn recovery_session_unlock_uses_frozen_device_key_and_rejects_pending_session() {
        let fixture = crate::test_support::committed_event::endpoint_anchor();
        let principal = fixture.anchor.did().as_str();
        let signer = Arc::new(crate::event_signer::build_ed25519_device_signer(
            [12u8; 32],
            principal,
            "ak:device:0196419b-0000-7000-8000-000000000003",
        ));
        let backup = arkret_sdk::KeyBackupSummary {
            backup_id: arkret_sdk::BackupId::new("ak:backup:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
            actor_id: arkret_sdk::ActorId::account(fixture.account.clone()),
            device_id: None,
            backup_kind: arkret_sdk::BackupKind::SecretStorage,
            backup_version: arkret_sdk::NonEmptyString::new("kb_1").unwrap(),
            supersedes_id: None,
            supersedes_digest: None,
            created_at: arkret_canonical::Timestamp::now(),
            updated_at: None,
            expires_at: None,
            retention: None,
            ciphertext_digest: arkret_sdk::Hash::new(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap(),
            encryption: arkret_sdk::KeyBackupSummaryEncryption {
                recipient_method: arkret_sdk::KeyBackupRecipientMethod::SecretStorageKey,
                recipient_key_ref: Some("mls_group_secrets_backup_key".to_owned()),
            },
            series_id: arkret_sdk::BackupSeriesId::new(
                "ak:backup_series:0196419b-0000-7000-8000-000000000002",
            )
            .unwrap(),
            series_sequence: 0,
            contents: vec![
                serde_json::from_value(
                    serde_json::json!({"item_kind":"recovery_key_share","secret_id":"share"}),
                )
                .unwrap(),
            ],
            replaced_by_backup_id: None,
        };
        let account = backup.actor_id.as_account_id().unwrap().clone();
        let multibase = signer.public_key_multibase().unwrap();
        let frozen_did = format!("did:key:{multibase}");
        let verification_method = format!("{frozen_did}#{multibase}");
        let realm_id =
            arkret_sdk::RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5")
                .unwrap();
        let commit_id = arkret_sdk::StreamCommitId::from_digest([9; 32]);
        let now = crate::clock::now_utc_canonical();
        let mut session_value = json!({
            "schema": "ak.schema.recovery_session.v1",
            "request_id": "ak:request:0198ff00-0000-7000-8000-00000000000b",
            "recovery_session_id": "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c",
            "session_grant_ref": crate::identity::account_auth::grant_dpop::test_session_grant_ref(account.station_id.clone()),
            "session_grant_cnf_jkt": "Q25mSmt0Rml4dHVyZVZhbHVlMDAwMDAwMDAwMDAwMDAwMDAwMA",
            "account_id": account,
            "requesting_device_id": "ak:device:0196419b-0000-7000-8000-000000000003",
            "requesting_device_public_key_did": frozen_did,
            "trust_domain": "ak:trust_domain:example.net",
            "policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
            "policy_revision": 1,
            "identity_model": "pcr_policy",
            "current_device_generation": 1,
            "current_endpoint_auth_bundle": fixture.endpoint_auth_bundle.bundle,
            "realm_stream_head": {
                "stream_ref": {"kind": "realm", "realm_id": realm_id},
                "stream_position": 12,
                "commit_id": commit_id
            },
            "publication_authority_context": {
                "authority_commit_id": commit_id,
                "scope_ref": {"kind": "realm", "realm_id": realm_id},
                "authority_set_policy": {
                    "schema": "ak.schema.authority_set_policy.v1",
                    "authority_set_id": "ak.authority_set.principal_control.v1",
                    "policy_kind": "principal_control",
                    "scope_ref": {"kind": "realm", "realm_id": realm_id},
                    "source_commit_id": commit_id,
                    "authorization_rules": [{
                        "rule_id": "identity_recovery",
                        "issuer_role": "identity_recovery",
                        "allowed_actions": ["ak.device.reanchor"],
                        "issuers": [{"verification_method": verification_method}],
                        "min_signature_count": 1
                    }]
                },
                "allowed_actions": ["ak.device.reanchor"]
            },
            "publication_authority_context_digest":
                "sha256:abababababababababababababababababababababababababababababababab",
            "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "state": "verified",
            "proof_summary": {
                "kind": "recovery_unlock",
                "proof_digest":
                    "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
            },
            "expires_at": now + jiff::SignedDuration::from_mins(10),
            "created_at": now - jiff::SignedDuration::from_mins(1),
            "updated_at": now
        });
        let session: arkret_sdk::RecoverySession =
            serde_json::from_value(session_value.clone()).unwrap();

        let proof = build_key_backup_unlock_proof(
            &backup,
            principal,
            "ak:device:0196419b-0000-7000-8000-000000000003",
            Some(&session),
            None,
            "https://station.example",
            &signer,
        )
        .unwrap();
        assert!(matches!(
            proof.authority,
            arkret_sdk::KeyBackupUnlockAuthority::RecoverySession { .. }
        ));
        assert_eq!(
            proof.signature_proof.verification_method.as_str(),
            verification_method
        );
        assert_eq!(proof.challenge.as_str(), session.challenge.as_str());
        assert_eq!(proof.expires_at, session.expires_at);
        let signature = Signature::from_slice(
            &B64.decode(proof.signature_proof.signature.as_str())
                .unwrap(),
        )
        .unwrap();
        ed25519_dalek::SigningKey::from_bytes(&[12u8; 32])
            .verifying_key()
            .verify_strict(&proof.signing_payload_bytes().unwrap(), &signature)
            .unwrap();

        session_value["state"] = json!("pending");
        session_value
            .as_object_mut()
            .unwrap()
            .remove("proof_summary");
        let pending: arkret_sdk::RecoverySession = serde_json::from_value(session_value).unwrap();
        assert!(
            build_key_backup_unlock_proof(
                &backup,
                principal,
                "ak:device:0196419b-0000-7000-8000-000000000003",
                Some(&pending),
                None,
                "https://station.example",
                &signer,
            )
            .is_err()
        );
    }

    #[test]
    fn unlock_backoff_reports_remaining_retry_window() {
        clear_key_backup_unlock_memory();
        let scope = "server|principal=alice";

        assert!(key_backup_unlock_backoff_remaining_ms(scope).is_none());
        note_key_backup_unlock_backoff(scope, 30_000);
        let remaining = key_backup_unlock_backoff_remaining_ms(scope)
            .expect("backoff must be visible after rate limit");
        assert!(remaining > 0 && remaining <= 30_000);
        let no_hint_scope = "server|principal=no-hint";
        note_key_backup_unlock_backoff(no_hint_scope, 0);
        let remaining = key_backup_unlock_backoff_remaining_ms(no_hint_scope).unwrap();
        assert!(remaining > 0 && remaining <= 1_000);
    }
    #[tokio::test]
    async fn backup_predecessor_download_waits_on_typed_rate_limits_only() {
        for (hint, expected) in [(Some(250), 250_u128), (None, 0), (Some(4200), 4200)] {
            let mut problem = arkret_sdk::Problem::new("rate_limited", 429, "slow down");
            if let Some(delay) = hint {
                problem = problem.with_extension("retry_after_ms", serde_json::json!(delay));
            }
            let error = anyhow::Error::from(arkret_sdk::Error::Api {
                status: 429,
                error: Box::new(problem),
                retry_after: None,
            })
            .context("fetch active secret_storage series tail");
            let mut results = std::collections::VecDeque::from([Err(error), Ok(7_u32)]);
            let mut waits = Vec::new();
            let body = retry_key_backup_unlock(
                || std::future::ready(results.pop_front().unwrap()),
                |delay| {
                    waits.push(delay);
                    std::future::ready(())
                },
                |error| error,
            )
            .await
            .unwrap();
            assert_eq!(body, 7);
            assert_eq!(waits.len(), 1);
            assert!((expected.max(1_000)..=expected.max(1_200)).contains(&waits[0].as_millis()));
            assert!(results.is_empty());
        }
        let backoff = anyhow::Error::from(KeyBackupUnlockBackoff {
            retry_after_ms: 900,
        })
        .context("another caller observed the account cooldown");
        assert_eq!(
            key_backup_unlock_retry_delay(&backoff),
            Some(std::time::Duration::from_millis(900))
        );
        let mut waited = false;
        let rejected = retry_key_backup_unlock::<(), _, _, _, _, _>(
            || std::future::ready(Err(anyhow::anyhow!("signature invalid"))),
            |_| {
                waited = true;
                std::future::ready(())
            },
            |error| error,
        )
        .await;
        assert!(rejected.is_err());
        assert!(!waited);
    }

    #[test]
    fn delete_challenge_enforces_six_frozen_anchors_and_signs_all_four_high_risk_branches() {
        let issued_at: arkret_canonical::Timestamp = "2026-09-23T00:00:00.000Z".parse().unwrap();
        let expires_at: arkret_canonical::Timestamp = "2026-09-23T00:05:00.000Z".parse().unwrap();
        let account_id = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let tail_backup_id =
            arkret_sdk::BackupId::new("ak:backup:0196419b-0000-7000-8000-000000000001").unwrap();
        let policy_commit: arkret_wire::StreamCommitId =
            "ak:stream_commit:AXhKITzz2LgqYwjEx7_O3gNJ1DFsB6563X_fKZ-Lqk1X"
                .parse()
                .unwrap();
        let root_commit: arkret_wire::StreamCommitId =
            "ak:stream_commit:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
                .parse()
                .unwrap();
        let series_id = arkret_sdk::BackupSeriesId::new(
            "ak:backup_series:0196419b-0000-7000-8000-000000000002",
        )
        .unwrap();
        let challenge = arkret_sdk::KeysBackupsDeleteChallenge {
            challenge_token: arkret_sdk::Base64UrlString::new("BBBBBBBBBBBBBBBBBBBBBB").unwrap(),
            challenge: arkret_sdk::Base64UrlString::new("A".repeat(43)).unwrap(),
            operation: arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1
                .to_owned(),
            account_id: account_id.clone(),
            backup_id: tail_backup_id.clone(),
            tail_backup_id: tail_backup_id.clone(),
            policy_authority_commit_ref: Some(policy_commit.clone()),
            root_authority_commit_ref: root_commit.clone(),
            active_series_id: series_id.clone(),
            series_pointer_revision: 3,
            series_tail_mutation_revision: 5,
            audience: arkret_sdk::NonEmptyString::new("https://station.example").unwrap(),
            service_id: account_id.station_id.clone(),
            request_id: "ak:request:01964137-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            issued_at,
            expires_at,
        };
        let expected = ExpectedDeleteChallengeAnchors {
            account_id: account_id.clone(),
            audience: "https://station.example".to_owned(),
            tail_backup_id: tail_backup_id.clone(),
            policy_authority_commit_ref: Some(policy_commit),
            root_authority_commit_ref: root_commit,
            active_series_id: series_id,
            series_pointer_revision: 3,
            series_tail_mutation_revision: 5,
        };
        let key_a = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
        let key_b = ed25519_dalek::SigningKey::from_bytes(&[22u8; 32]);
        let method_a = arkret_sdk::DidUrl::new("did:web:alice.example#dev-1").unwrap();
        let method_b = arkret_sdk::DidUrl::new("did:web:alice.example#dev-2").unwrap();
        let dev_a =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000003").unwrap();
        let dev_b =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000004").unwrap();
        let req_id: arkret_sdk::RequestId = "ak:request:01964137-0000-7000-8000-000000000009"
            .parse()
            .unwrap();

        let verify_sig = |leaf: &arkret_wire::PayloadProof,
                          transcript: &serde_json::Value,
                          vk: &VerifyingKey| {
            let (digest, bytes) = challenge
                .delete_proof_binding_bytes(transcript, &leaf.verification_method, issued_at)
                .unwrap();
            assert_eq!(leaf.payload_digest.as_ref(), Some(&digest));
            let sig = Signature::from_slice(&B64.decode(leaf.signature.as_ref().unwrap()).unwrap())
                .unwrap();
            vk.verify_strict(&bytes, &sig).unwrap();
        };

        // 1. recovery_unlock
        let r1 = build_key_backup_delete_request(
            &challenge,
            &expected,
            req_id.clone(),
            None,
            issued_at,
            KeyBackupDeleteProofSigner::RecoveryUnlock {
                verification_method: method_a.clone(),
                signing_key: &key_a,
            },
        )
        .unwrap();
        let arkret_models_crypto::KeysBackupsEraseRequestBody::Package { proof, .. } = r1 else {
            panic!("expected package erase")
        };
        assert_eq!(proof.authority_branch(), "recovery_unlock");
        if let arkret_models_crypto::HighRiskAuthorityProof::RecoveryUnlock(b) = &proof {
            verify_sig(
                &b.proof,
                &challenge.delete_intent_transcript_for_recovery_unlock(None),
                &key_a.verifying_key(),
            );
        } else {
            panic!("expected recovery_unlock");
        }

        // 2. did_root
        let r2 = build_key_backup_delete_request(
            &challenge,
            &expected,
            req_id.clone(),
            None,
            issued_at,
            KeyBackupDeleteProofSigner::DidRoot {
                verification_method: method_a.clone(),
                signing_key: &key_a,
            },
        )
        .unwrap();
        let arkret_models_crypto::KeysBackupsEraseRequestBody::Package { proof, .. } = r2 else {
            panic!("expected package erase")
        };
        assert_eq!(proof.authority_branch(), "did_root");
        if let arkret_models_crypto::HighRiskAuthorityProof::DidRoot(b) = &proof {
            verify_sig(
                &b.proof,
                &challenge.delete_intent_transcript_for_did_root(None),
                &key_a.verifying_key(),
            );
        } else {
            panic!("expected did_root");
        }

        // 3. device_quorum
        let quorum = [
            (dev_a, method_a.clone(), &key_a),
            (dev_b, method_b.clone(), &key_b),
        ];
        let r3 = build_key_backup_delete_request(
            &challenge,
            &expected,
            req_id.clone(),
            None,
            issued_at,
            KeyBackupDeleteProofSigner::DeviceQuorum {
                min_device_count: 2,
                devices: &quorum,
            },
        )
        .unwrap();
        let arkret_models_crypto::KeysBackupsEraseRequestBody::Package { proof, .. } = r3 else {
            panic!("expected package erase")
        };
        assert_eq!(proof.authority_branch(), "device_quorum");
        if let arkret_models_crypto::HighRiskAuthorityProof::DeviceQuorum(b) = &proof {
            let transcript = challenge.delete_intent_transcript_for_device_quorum(None, 2);
            verify_sig(&b.signatures[0].proof, &transcript, &key_a.verifying_key());
            verify_sig(&b.signatures[1].proof, &transcript, &key_b.verifying_key());
        } else {
            panic!("expected device_quorum");
        }

        // 4. trusted_recovery_service
        let trs_id = arkret_sdk::DidCoreId::new("ak:did_core:web:recovery.example").unwrap();
        let trs_method = arkret_sdk::DidUrl::new("did:web:recovery.example#svc-1").unwrap();
        let r4 = build_key_backup_delete_request(
            &challenge,
            &expected,
            req_id.clone(),
            None,
            issued_at,
            KeyBackupDeleteProofSigner::TrustedRecoveryService {
                recovery_service_id: trs_id.clone(),
                initiating_device_method: method_a.clone(),
                initiating_device_key: &key_a,
                recovery_service_method: trs_method,
                recovery_service_key: &key_b,
            },
        )
        .unwrap();
        let arkret_models_crypto::KeysBackupsEraseRequestBody::Package { proof, .. } = r4 else {
            panic!("expected package erase")
        };
        assert_eq!(proof.authority_branch(), "trusted_recovery_service");
        if let arkret_models_crypto::HighRiskAuthorityProof::TrustedRecoveryService(b) = &proof {
            let transcript =
                challenge.delete_intent_transcript_for_trusted_recovery_service(None, &trs_id);
            verify_sig(
                &b.initiating_device_proof,
                &transcript,
                &key_a.verifying_key(),
            );
            verify_sig(
                &b.recovery_service_proof,
                &transcript,
                &key_b.verifying_key(),
            );
        } else {
            panic!("expected trusted_recovery_service");
        }

        // Drifting any of the 6 frozen anchors fails closed before signing.
        let mut drifted = expected.clone();
        drifted.series_tail_mutation_revision += 1;
        assert!(
            build_key_backup_delete_request(
                &challenge,
                &drifted,
                req_id.clone(),
                None,
                issued_at,
                KeyBackupDeleteProofSigner::DidRoot {
                    verification_method: method_a.clone(),
                    signing_key: &key_a,
                },
            )
            .is_err()
        );
        let mut drifted_ptr = expected.clone();
        drifted_ptr.series_pointer_revision += 1;
        assert!(
            build_key_backup_delete_request(
                &challenge,
                &drifted_ptr,
                req_id,
                None,
                issued_at,
                KeyBackupDeleteProofSigner::DidRoot {
                    verification_method: method_a,
                    signing_key: &key_a,
                },
            )
            .is_err()
        );
    }
}
