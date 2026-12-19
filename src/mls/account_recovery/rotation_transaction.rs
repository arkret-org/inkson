use anyhow::{Context, Result, anyhow};
use arkret_models_crypto::{BackupKind, SecurityTransactionTerminalOutcome};
pub(super) use arkret_models_kernel::events_payloads::key_backup::ControllerBackupTrustAnchor;
use arkret_models_kernel::events_payloads::key_backup::resolve_controller_backup_trust_anchor;
use arkret_sdk::{BackupObjectRef, BackupRotationKind};
use arkret_wire::{BackupSeriesId, Base64UrlString, Did, Hash, TransactionId};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use garth::mls::backup_series::fresh_backup_id;
use garth::{PutSecretOptions, SecretClass, SecretDurability, SecureKeyStore};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::mls::runtime::{active_secret_storage_series_id_for, iter_backup_bodies};
use crate::recovery_crypto::derive_vault_kek;

const PENDING_ROTATION_INDEX_KEY: &str = "security_rotation.pending.v1";

pub(crate) struct CompletedSecurityRotation {
    pub(crate) transaction_id: TransactionId,
    pub(crate) new_secret_version: u64,
    pub(crate) replacement_backup_count: usize,
}

pub(crate) struct PreparedRotationBackupMaterial {
    pub(crate) rotation: crate::mls::runtime::AccountMlsSecretRotation,
    pub(crate) new_secret_commitment: Hash,
    pub(crate) classes: Vec<PreparedRotationBackupClass>,
}

pub(crate) struct PreparedRotationBackupClass {
    pub(crate) backup_kind: BackupRotationKind,
    pub(crate) previous_series_id: BackupSeriesId,
    pub(crate) new_series_id: BackupSeriesId,
    pub(crate) new_backup_bodies: Vec<arkret_sdk::KeyBackup>,
    pub(crate) old_backups: Vec<BackupObjectRef>,
}

pub(crate) fn prepare_rotation_backup_material(
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    device_id: &str,
    recovery_words: &str,
    snapshots: &std::collections::BTreeMap<
        String,
        garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    >,
    list_payload: &Value,
    signer: &std::sync::Arc<crate::event_signer::InksonEventSigner>,
    trust_anchor: &ControllerBackupTrustAnchor,
    policy: Option<&arkret_models_crypto::RecoveryPolicySummary>,
) -> Result<PreparedRotationBackupMaterial> {
    let normalized = crate::recovery_crypto::normalize_recovery_key_input(recovery_words)
        .ok_or_else(|| anyhow!("a valid 24-word Recovery Key is required"))?;
    let rotation = crate::mls::runtime::prepare_account_mls_secret_rotation(
        secure_store,
        authority,
        snapshots,
    )
    .map_err(|error| anyhow!(error.user_message()))?;
    if !rotation.failed_realms.is_empty() {
        return Err(anyhow!(
            "security rotation cannot omit locally held MLS history Realms"
        ));
    }

    let kek = derive_vault_kek(normalized.as_bytes()).context("derive recovery KEK")?;
    let account_backup_id = fresh_backup_id()?;
    let auth = rotation_key_backup_authorization_binding(signer, trust_anchor)?;
    let sign = |bytes: &[u8]| {
        signer.sign_raw(bytes).map_err(|error| {
            arkret_crypto::KeyBackupError::InvalidInput(format!(
                "device key backup signature: {error}"
            ))
        })
    };
    let mut secrets =
        crate::mls::runtime::load_account_mls_secret_versions(secure_store, authority)?;
    secrets.push(crate::mls::runtime::StoredAccountMlsSecret {
        version: rotation.new_version,
        secret: rotation.new_secret.clone(),
    });
    let namespaces = crate::account_data::account_data_namespace_keys(secure_store, authority)?;
    let account_body = super::backup_body::build_account_secret_keybag(
        account_backup_id.as_str(),
        authority,
        device_id,
        &kek,
        &secrets,
        &namespaces,
        None,
        &auth,
        &sign,
        None,
    )?;
    // Open the exact replacement envelope before admitting any irreversible effect.
    let (restored, version) = super::backup_body::decrypt_mls_account_secret_backup(
        &signer
            .verifying_key()
            .context("missing rotation signer public key")?,
        normalized.as_bytes(),
        &serde_json::to_value(&account_body)?,
    )?;
    let restored = Zeroizing::new(restored);
    anyhow::ensure!(
        restored.as_slice() == rotation.new_secret.as_bytes() && version == rotation.new_version,
        "replacement backup cannot recover staged MLS material"
    );
    let mut new_bodies = vec![account_body];
    if let Some(policy) = policy {
        anyhow::ensure!(
            &policy.account_id == authority,
            "recovery policy belongs to another account"
        );
        let now = arkret_canonical::Timestamp::now();
        for method in &policy.methods {
            let arkret_models_crypto::RecoveryMethod::RecoveryUnlock { keys } = method else {
                continue;
            };
            let mut count = 0;
            for key in keys {
                let hpke = &key.backup_hpke;
                if hpke.revoked_at.is_some() || hpke.not_before > now || hpke.expires_at <= now {
                    continue;
                }
                let public =
                    arkret_sdk::decode_multibase_base58btc(hpke.public_key_multibase.as_str())?;
                let (codec, offset) = arkret_sdk::decode_multicodec_varint(&public)
                    .ok_or_else(|| anyhow!("backup HPKE key has no multicodec"))?;
                anyhow::ensure!(
                    codec == 0xec && public.len().saturating_sub(offset) == 32,
                    "backup recipient is not an X25519 public multikey"
                );
                let predecessor =
                    serde_json::to_value(new_bodies.last().expect("passphrase genesis"))?;
                let packet =
                    crate::key_backup::build_recovery_public_key_backup_body_for_items_in_series(
                        fresh_backup_id()?.as_str(),
                        &arkret_sdk::ActorId::account(authority.clone()),
                        device_id,
                        &public[offset..],
                        hpke.key_agreement_ref.as_str(),
                        BackupKind::SecretStorage,
                        super::backup_body::account_secret_items(&secrets, &namespaces)?,
                        (policy.policy_id.as_str(), policy.policy_revision),
                        None,
                        Some(&predecessor),
                        &auth,
                        &sign,
                        None,
                    )?;
                new_bodies.push(packet);
                count += 1;
            }
            anyhow::ensure!(
                count > 0,
                "recovery_unlock requires a currently valid backup recipient for rotation"
            );
        }
    }
    new_bodies.sort_by(|left, right| left.backup_id.cmp(&right.backup_id));
    let secret_storage = prepare_class(
        list_payload,
        BackupRotationKind::SecretStorage,
        "secret_storage",
        new_bodies,
    )?;

    let commitment = rotation_commitment(&rotation.new_secret)?;

    Ok(PreparedRotationBackupMaterial {
        rotation,
        new_secret_commitment: commitment,
        classes: vec![secret_storage],
    })
}

fn rotation_commitment(secret: &str) -> Result<Hash> {
    Ok(Hash::new(arkret_sdk::canonical::sha256_digest(
        &arkret_sdk::canonical::canonical_json_bytes(&serde_json::json!({
            "domain": "org.arkret.inkson.account_mls_secret_commitment.v1",
            "secret": secret,
        }))?,
    ))?)
}

async fn approval_client(
    api: &crate::transport::TransportClient,
) -> Result<arkret_sdk::http_client::Client> {
    let gate = crate::identity::account_auth::resolve_principal_gate_account_base_url(
        api.base_url().as_str(),
    )
    .await?;
    let base = crate::identity::session_refresh::sdk_base_url_from_gate_account_base_url(&gate)?;
    Ok(api.sdk_http_client()?.with_base_url(base)?)
}

fn rotation_key_backup_authorization_binding(
    signer: &std::sync::Arc<crate::event_signer::InksonEventSigner>,
    trust_anchor: &ControllerBackupTrustAnchor,
) -> Result<arkret_crypto::backup::KeyBackupAuthorizationBinding> {
    let device_id = signer
        .device_id()
        .ok_or_else(|| anyhow!("active key backup signer has no bound device id"))?;
    Ok(arkret_crypto::backup::KeyBackupAuthorizationBinding {
        device_id: arkret_sdk::DeviceId::new(device_id.to_owned())?,
        verification_method: arkret_sdk::DidUrl::new(signer.verification_method().to_owned())
            .map_err(anyhow::Error::msg)?,
        signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: trust_anchor.authorize_event_id.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_device_revoke_security_rotation(
    api: &crate::transport::TransportClient,
    secure_store: std::sync::Arc<dyn SecureKeyStore + Send + Sync>,
    state_store: &crate::runtime::input::StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    current_device_id: &str,
    target_device_id: &str,
    recovery_words: &str,
    snapshots: &std::collections::BTreeMap<
        String,
        garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    >,
) -> Result<CompletedSecurityRotation> {
    let actor_id = authority.principal_id.as_str();
    if current_device_id == target_device_id {
        return Err(anyhow!("a device cannot revoke itself"));
    }
    if let Some(pending) = load_pending_rotation(secure_store.as_ref(), target_device_id)? {
        if pending.actor_id != actor_id || pending.current_device_id != current_device_id {
            return Err(anyhow!(
                "pending security rotation belongs to a different actor or controller device"
            ));
        }
        return resume_device_revoke_security_rotation(
            api,
            secure_store,
            state_store,
            authority,
            actor_id,
            current_device_id,
            target_device_id,
            pending.transaction_id,
        )
        .await;
    }
    let http = api.sdk_http_client()?;
    let submitter = api.event_submitter()?;
    let list_payload = super::restore::fetch_mls_restore_payload(api, actor_id).await?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active device signer is required"))?;
    let control_realm =
        crate::identity::principal_control::resolve_accepted_for_authority(&http, authority)
            .await?;
    let expected_pointer = super::current_basis::state_from_payload(&list_payload)?;
    let basis = super::current_basis::ConfirmedBackupBasis::read(
        api,
        authority,
        &control_realm,
        current_device_id,
        Some(&expected_pointer),
    )
    .await?;
    let trust_anchor = basis.trust_anchor()?;
    let policy = crate::recovery_flow::fetch_active_recovery_policy(api).await?;
    let prepared = prepare_rotation_backup_material(
        secure_store.as_ref(),
        authority,
        current_device_id,
        recovery_words,
        snapshots,
        &list_payload,
        &signer,
        trust_anchor,
        policy.as_ref(),
    )?;

    // The authenticated backup projection names the observed PCR basis.
    let source_stream_commit_id = basis.state()?.authority_commit_id.clone();
    let revoke = crate::operation::ak_ops::device_revoke(
        control_realm.as_str(),
        authority,
        target_device_id,
        current_device_id,
        "user_request",
    )?
    .build_sdk_event(current_device_id)?;
    let mut pointer_events = Vec::with_capacity(prepared.classes.len());
    for class in &prepared.classes {
        pointer_events.push(build_active_series_event(
            &control_realm,
            actor_id,
            authority,
            class.backup_kind,
            class.new_series_id.as_str(),
            active_pointer_version(&list_payload, class.backup_kind)?
                .checked_add(1)
                .ok_or_else(|| anyhow!("backup pointer version overflow"))?,
            std::slice::from_ref(&class.previous_series_id),
            &source_stream_commit_id,
            trust_anchor,
        )?);
    }
    let mut all_events = Vec::with_capacity(1 + pointer_events.len());
    all_events.push(revoke.into_intent());
    all_events.extend(
        pointer_events
            .into_iter()
            .map(crate::operation::LocalOperation::into_intent),
    );
    basis.check()?;
    let signed_events = submitter.author_independent_events(all_events).await?;
    basis.check()?;
    let mut submissions = submitter
        .prepare_initial_submissions(&signed_events)
        .await?;
    let revoke_submission = submissions.remove(0);
    let drafts = prepared
        .classes
        .iter()
        .zip(submissions)
        .map(
            |(class, submission)| crate::fresh_device_recovery::SecurityRotationBackupDraft {
                backup_kind: class.backup_kind,
                previous_series_id: class.previous_series_id.clone(),
                new_series_id: class.new_series_id.clone(),
                new_backup_bodies: class.new_backup_bodies.clone(),
                active_series_submission: submission,
                old_backups: class.old_backups.clone(),
            },
        )
        .collect();
    let transaction_id =
        TransactionId::new(format!("ak:transaction:{}", crate::operation::uuid_v7()))?;
    let create = crate::fresh_device_recovery::SecurityRotationDraft {
        transaction_id: transaction_id.clone(),
        account_id: authority.clone(),
        authorizing_device_id: arkret_sdk::DeviceId::new(current_device_id.to_owned())?,
        expires_at: crate::clock::now_utc() + jiff::SignedDuration::from_hours(1),
        revoke_submission,
        new_secret_commitment: prepared.new_secret_commitment.clone(),
        backup_rotations: drafts,
    }
    .into_create_request()?;

    basis.check()?;
    let staged = Zeroizing::new(serde_json::to_vec(&StagedRotationSecret::from_rotation(
        &prepared.rotation,
    )?)?);
    let transaction_store =
        crate::security_transaction::InksonSecurityTransactionStore::new(secure_store.clone());
    let staged_ref = transaction_store
        .stage_secret(&transaction_id, staged)
        .await
        .map_err(anyhow::Error::from)?;
    let engine = crate::security_transaction::security_transaction_engine(
        http.clone(),
        secure_store.clone(),
    );
    let workflow = crate::fresh_device_recovery::DeviceRevokeSecurityRotation::new(engine);
    basis.check()?;
    let context = signer.publication_context(&arkret_sdk::ActorId::account(authority.clone()))?;
    let target = create.approval_request(trust_anchor.generation_ref)?;
    let approval = approval_client(api)
        .await?
        .issue_security_rotation_approval(&target)
        .await?;
    let create = create.with_aa_rotation_approval(approval)?;
    basis.check()?;
    workflow
        .freeze_create(create.clone(), staged_ref.clone(), &context)
        .await?;
    save_pending_rotation(
        secure_store.as_ref(),
        target_device_id,
        &PendingRotation {
            transaction_id: transaction_id.clone(),
            actor_id: actor_id.to_owned(),
            current_device_id: current_device_id.to_owned(),
        },
    )
    .await?;
    let mut transaction = workflow
        .create_or_resume(create, staged_ref, &context)
        .await
        .map_err(anyhow::Error::from)?;
    basis.check()?;
    drive_security_rotation(
        api,
        secure_store,
        state_store,
        authority,
        actor_id,
        current_device_id,
        target_device_id,
        &mut transaction,
    )
    .await
}

async fn resume_device_revoke_security_rotation(
    api: &crate::transport::TransportClient,
    secure_store: std::sync::Arc<dyn SecureKeyStore + Send + Sync>,
    state_store: &crate::runtime::input::StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    current_device_id: &str,
    target_device_id: &str,
    transaction_id: TransactionId,
) -> Result<CompletedSecurityRotation> {
    let http = api.sdk_http_client()?;
    let engine =
        crate::security_transaction::security_transaction_engine(http, secure_store.clone());
    let workflow = crate::fresh_device_recovery::DeviceRevokeSecurityRotation::new(engine);
    let store =
        crate::security_transaction::InksonSecurityTransactionStore::new(secure_store.clone());
    let local = garth::SecurityTransactionStore::load(&store, &transaction_id)?
        .ok_or_else(|| anyhow!("missing frozen security rotation request"))?;
    let mut transaction = if local.last_observed_resource.is_none() {
        let arkret_models_crypto::SecurityTransactionCreateRequestBody::SecurityRotation(create) =
            serde_json::from_slice(&local.canonical_create_request)?
        else {
            anyhow::bail!("wrong transaction kind for pending rotation")
        };
        anyhow::ensure!(
            &create.account_id == authority
                && create.authorizing_device_id.as_str() == current_device_id
                && create.transaction_id == transaction_id,
            "rotation principal mismatch"
        );
        let signer =
            crate::event_signer::active_signer().ok_or_else(|| anyhow!("missing active signer"))?;
        let context =
            signer.publication_context(&arkret_sdk::ActorId::account(authority.clone()))?;
        workflow
            .create_or_resume(
                create,
                local
                    .staged_secret_ref
                    .ok_or_else(|| anyhow!("missing staged secret"))?,
                &context,
            )
            .await?
    } else if let Some(transaction) = workflow
        .retry_byte_identical_pending(&transaction_id)
        .await?
    {
        transaction
    } else {
        workflow.refresh(&transaction_id).await?
    };
    drive_security_rotation(
        api,
        secure_store,
        state_store,
        authority,
        actor_id,
        current_device_id,
        target_device_id,
        &mut transaction,
    )
    .await
}

fn rotation_resource(
    transaction: &arkret_sdk::SecurityTransaction,
) -> Result<&arkret_models_crypto::SecurityRotationTransaction> {
    match transaction {
        arkret_sdk::SecurityTransaction::SecurityRotation(rotation) => Ok(rotation),
        _ => Err(anyhow!("Recovery cannot select Rotation steps")),
    }
}

async fn drive_security_rotation(
    api: &crate::transport::TransportClient,
    secure_store: std::sync::Arc<dyn SecureKeyStore + Send + Sync>,
    state_store: &crate::runtime::input::StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    _actor_id: &str,
    current_device_id: &str,
    target_device_id: &str,
    transaction: &mut arkret_sdk::SecurityTransaction,
) -> Result<CompletedSecurityRotation> {
    let http = api.sdk_http_client()?;
    let transaction_id = transaction.transaction_id().clone();
    let engine = crate::security_transaction::security_transaction_engine(
        http.clone(),
        secure_store.clone(),
    );
    let workflow = crate::fresh_device_recovery::DeviceRevokeSecurityRotation::new(engine);
    // A server rotation closes after exactly four accepted steps. Continue
    // only a paused irreversible prefix, never an ordinary pending worker.
    let mut renewed = false;
    let mut fenced = false;
    for _ in 0..8 {
        let rotation = rotation_resource(transaction)?;
        anyhow::ensure!(
            &rotation.account_id == authority
                && rotation.authorizing_device_id.as_str() == current_device_id,
            "security rotation belongs to another account or device"
        );
        if !fenced && !rotation.accepted_steps.is_empty() {
            let revoke: arkret_sdk::DeviceRevokePayload = serde_json::from_value(
                serde_json::to_value(&rotation.prepared_plan.revoke_unit.request.event.payload)?,
            )?;
            anyhow::ensure!(
                revoke.device_id.as_str() == target_device_id,
                "rotation revocation target mismatch"
            );
            garth::endpoint_auth::record_revocation(
                secure_store.as_ref(),
                authority,
                &revoke.device_id,
                rotation
                    .revoke_command_outcome
                    .as_ref()
                    .context("accepted rotation lacks revoke decision")?
                    .decided_at,
            )
            .await?;
            crate::identity::device_directory::invalidate_actor(&authority.to_string());
            fenced = true;
        }
        if rotation.terminal_outcome.is_some() {
            break;
        }
        if rotation.continuation_basis.is_some() {
            anyhow::ensure!(!renewed, "rotation paused again; fresh approval required");
            let anchor =
                current_controller_backup_trust_anchor(&http, authority, current_device_id).await?;
            let target = rotation.approval_request(
                anchor.generation_ref,
                crate::clock::now_utc() + jiff::SignedDuration::from_mins(10),
            )?;
            let aa_rotation_approval = approval_client(api)
                .await?
                .issue_security_rotation_approval(&target)
                .await?;
            *transaction = workflow
                .continue_with_approval(
                    &transaction_id,
                    &arkret_models_crypto::SecurityTransactionContinueRequestBody {
                        aa_rotation_approval,
                    },
                )
                .await?;
            renewed = true;
        } else {
            *transaction = workflow.refresh(&transaction_id).await?;
        }
    }
    let resource = rotation_resource(transaction)?;
    if resource.terminal_outcome.is_some() && resource.accepted_steps.is_empty() {
        clear_pending_rotation(secure_store.as_ref(), target_device_id)?;
        anyhow::bail!("security rotation ended before revocation");
    }
    anyhow::ensure!(
        security_rotation_is_completed(transaction) && resource.accepted_steps.len() == 4,
        "security rotation still pending; resume the original transaction"
    );
    let expected = &resource.prepared_plan.new_secret_commitment;
    let transaction_store =
        crate::security_transaction::InksonSecurityTransactionStore::new(secure_store.clone());
    let version = if let Some(staged) = transaction_store.load_staged_secret(&transaction_id)? {
        let staged: StagedRotationSecret = serde_json::from_slice(staged.as_slice())
            .context("decode staged MLS rotation material")?;
        let rotation = staged.into_rotation();
        anyhow::ensure!(
            &rotation_commitment(&rotation.new_secret)? == expected,
            "staged rotation commitment mismatch"
        );
        crate::mls::runtime::commit_account_mls_secret_rotation(
            state_store,
            secure_store.as_ref(),
            authority,
            &rotation,
        )
        .await?;
        rotation.new_version
    } else {
        // Crash after durable activation and before removal of the local pointer.
        let current =
            crate::mls::runtime::load_account_mls_secret(secure_store.as_ref(), authority)?
                .ok_or_else(|| anyhow!("missing staged and active secret; recovery required"))?;
        anyhow::ensure!(
            &rotation_commitment(&current.secret)? == expected,
            "missing staged MLS material; recovery required"
        );
        current.version
    };
    crate::account_data::migrate_account_data_core_generation(
        &api.event_submitter()?,
        secure_store.as_ref(),
        authority,
    )
    .await?;
    workflow.finish_local_rotation(&transaction_id).await?;
    clear_pending_rotation(secure_store.as_ref(), target_device_id)?;
    Ok(CompletedSecurityRotation {
        transaction_id,
        new_secret_version: version,
        replacement_backup_count: rotation_backup_count(transaction)?,
    })
}

fn security_rotation_is_completed(transaction: &arkret_sdk::SecurityTransaction) -> bool {
    matches!(transaction,arkret_sdk::SecurityTransaction::SecurityRotation(rotation)
        if matches!(rotation.terminal_outcome,Some(SecurityTransactionTerminalOutcome::Completed { .. })))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StagedRotationSecret {
    previous_version: u64,
    new_version: u64,
    new_secret: String,
    rewrapped_checkpoints:
        std::collections::BTreeMap<String, garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
}

impl StagedRotationSecret {
    fn from_rotation(rotation: &crate::mls::runtime::AccountMlsSecretRotation) -> Result<Self> {
        if rotation.new_secret.is_empty() {
            return Err(anyhow!("staged MLS rotation secret is empty"));
        }
        Ok(Self {
            previous_version: rotation.previous_version,
            new_version: rotation.new_version,
            new_secret: rotation.new_secret.clone(),
            rewrapped_checkpoints: rotation.rewrapped_checkpoints.clone(),
        })
    }

    fn into_rotation(self) -> crate::mls::runtime::AccountMlsSecretRotation {
        crate::mls::runtime::AccountMlsSecretRotation {
            previous_version: self.previous_version,
            new_version: self.new_version,
            new_secret: self.new_secret,
            rewrapped_checkpoints: self.rewrapped_checkpoints,
            failed_realms: Vec::new(),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingRotation {
    transaction_id: TransactionId,
    actor_id: String,
    current_device_id: String,
}

fn pending_rotation_key(target_device_id: &str) -> Result<String> {
    Ok(crate::secure_key_store::account_scoped_device_key(
        &format!("{PENDING_ROTATION_INDEX_KEY}.{target_device_id}"),
    )?)
}

fn load_pending_rotation(
    secure_store: &dyn SecureKeyStore,
    target_device_id: &str,
) -> Result<Option<PendingRotation>> {
    secure_store
        .get_secret_bytes(&pending_rotation_key(target_device_id)?)?
        .map(|bytes| serde_json::from_slice(&bytes).context("decode pending security rotation"))
        .transpose()
}

async fn save_pending_rotation(
    secure_store: &dyn SecureKeyStore,
    target_device_id: &str,
    pending: &PendingRotation,
) -> Result<()> {
    let bytes = serde_json::to_vec(pending)?;
    secure_store
        .put_secret(
            &pending_rotation_key(target_device_id)?,
            &bytes,
            PutSecretOptions {
                durability: SecretDurability::DurableBeforeReturn,
                class: SecretClass::General,
            },
        )
        .await?;
    Ok(())
}

fn clear_pending_rotation(secure_store: &dyn SecureKeyStore, target_device_id: &str) -> Result<()> {
    match secure_store.delete_secret(&pending_rotation_key(target_device_id)?) {
        Ok(()) | Err(garth::SecureKeyStoreError::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn rotation_backup_count(transaction: &arkret_sdk::SecurityTransaction) -> Result<usize> {
    let plan = &rotation_resource(transaction)?.prepared_plan;
    Ok(plan
        .backup_rotations
        .iter()
        .map(|rotation| rotation.binding.new_backups.len())
        .sum())
}

/// Resolve the controller trust anchor from the current accepted keys/query
/// projection.
///
/// The mixed-A/B and stale-generation rules live in the SDK
/// (`resolve_controller_backup_trust_anchor`) so every client and the test
/// harnesses share one implementation; this is just the transport call.
/// Nothing here may synthesise a generation number: the whole point of the
/// anchor is that it comes from the authority's current state.
pub(super) async fn current_controller_backup_trust_anchor(
    http: &arkret_sdk::http_client::Client,
    // The closed `AccountId` of the account being backed up. Rebuilding it from
    // the principal plus the ambient authoring Station would pass the two
    // components as a loose identity, which account-lifecycle.md §156 forbids,
    // and the ambient slot is not installed yet during first enrollment.
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
) -> Result<ControllerBackupTrustAnchor> {
    let account_id = account_id.clone();
    let device = arkret_sdk::DeviceId::new(device_id.to_owned())?;
    let outcome = crate::transport::keys::query_keys(http, &account_id, device_id).await?;
    resolve_controller_backup_trust_anchor(&outcome, &account_id, &device)
        .map_err(|error| anyhow!("controller backup trust anchor unavailable: {error}"))
}

fn active_pointer_version(list_payload: &Value, kind: BackupRotationKind) -> Result<u64> {
    let wire_kind = wire_backup_kind(kind);
    list_payload
        .get("active_series")
        .and_then(|state| state.get(wire_kind))
        .filter(|pointer| pointer.get("state").and_then(Value::as_str) == Some("active"))
        .and_then(|record| record.get("series_pointer_version"))
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("active {wire_kind} pointer version is unavailable"))
}

pub(super) fn wire_backup_kind(kind: BackupRotationKind) -> &'static str {
    match kind {
        BackupRotationKind::SecretStorage => "secret_storage",
    }
}

fn signer_did_for_principal(signer_did: &str, principal: &arkret_sdk::DidCoreId) -> Result<Did> {
    let signer_did = Did::new(signer_did.to_owned())?;
    let signer_principal = arkret_sdk::project_did_to_core_id(&signer_did)?;
    if &signer_principal != principal {
        return Err(anyhow!(
            "active device signer DID does not project to the key-backup actor"
        ));
    }
    Ok(signer_did)
}

pub(super) fn build_active_series_event(
    principal_control_realm_id: &arkret_sdk::RealmId,
    actor_id: &str,
    // Closed account identity of the author; see
    // `current_controller_backup_trust_anchor`.
    account_id: &arkret_sdk::AccountId,
    kind: BackupRotationKind,
    series_id: &str,
    pointer_version: u64,
    previous_series_ids: &[BackupSeriesId],
    source_stream_commit_id: &arkret_sdk::StreamCommitId,
    trust_anchor: &ControllerBackupTrustAnchor,
) -> Result<crate::operation::LocalOperation> {
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active device signer is required"))?;
    let principal = crate::mls_api_helpers::principal_core_id(actor_id)?;
    if principal != account_id.principal_id {
        return Err(anyhow!(
            "active-series author does not match the supplied account"
        ));
    }
    let principal_did = signer_did_for_principal(signer.signer_did(), &principal)?;
    let verification_method = signer.verification_method_for_principal(&principal_did)?;
    let backup_kind = match kind {
        BackupRotationKind::SecretStorage => BackupKind::SecretStorage,
    };
    let unsigned = arkret_sdk::UnsignedKeyBackupActiveSeries::new(
        arkret_sdk::ActorId::account(account_id.clone()),
        backup_kind,
        BackupSeriesId::new(series_id.to_owned())?,
        pointer_version,
        previous_series_ids.to_vec(),
        source_stream_commit_id.clone(),
        crate::clock::now_utc(),
        verification_method,
        trust_anchor.clone(),
    )?;
    let signature = Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(signer.sign_raw(&unsigned.signing_payload_bytes()?)?),
    )
    .map_err(anyhow::Error::msg)?;
    let payload = unsigned.attach_signature(signature)?;
    // `new` would take the Station from the ambient authoring slot, which is
    // only installed once `describe` succeeds -- first enrollment authors this
    // pointer before that. The account's own Station is already closed in
    // `account_id` (account-lifecycle.md §156/§158), so name it explicitly.
    crate::operation::TypedOperationBuilder::new_for_station::<
        arkret_sdk::event_spec::KeyBackupActiveSeries,
    >(
        principal_control_realm_id.to_string(),
        actor_id,
        account_id.station_id.clone(),
        payload,
    )
    .build_sdk_event("inkson")
}

fn prepare_class(
    list_payload: &Value,
    backup_kind: BackupRotationKind,
    wire_kind: &str,
    new_backup_bodies: Vec<arkret_sdk::KeyBackup>,
) -> Result<PreparedRotationBackupClass> {
    let class = BackupKind::try_from(wire_kind).map_err(|error| anyhow!(error))?;
    let previous_series_id = active_secret_storage_series_id_for(list_payload, class)
        .ok_or_else(|| anyhow!("no authoritative {wire_kind} series is available"))?;
    let previous_series_id = BackupSeriesId::new(previous_series_id.to_owned())?;
    let expected_kind = match backup_kind {
        BackupRotationKind::SecretStorage => BackupKind::SecretStorage,
    };
    if new_backup_bodies.is_empty()
        || new_backup_bodies
            .iter()
            .any(|body| body.backup_kind != expected_kind)
    {
        return Err(anyhow!(
            "replacement {wire_kind} backups must be non-empty and match their rotation class"
        ));
    }
    let new_series_id = new_backup_bodies[0].series_id.clone();
    if new_backup_bodies
        .iter()
        .any(|body| body.series_id != new_series_id)
    {
        return Err(anyhow!(
            "replacement {wire_kind} backups must share one series_id"
        ));
    }
    if previous_series_id == new_series_id {
        return Err(anyhow!(
            "replacement {wire_kind} series must differ from the active series"
        ));
    }
    let mut old_backups = iter_backup_bodies(list_payload)
        .filter(|body| {
            body.get("series_id").and_then(Value::as_str) == Some(previous_series_id.as_str())
        })
        .map(backup_ref)
        .collect::<Result<Vec<_>>>()?;
    if old_backups.is_empty() {
        return Err(anyhow!(
            "authoritative {wire_kind} series has no erasable backup objects"
        ));
    }
    old_backups.sort_by(|left, right| left.backup_id.as_str().cmp(right.backup_id.as_str()));
    Ok(PreparedRotationBackupClass {
        backup_kind,
        previous_series_id,
        new_series_id,
        new_backup_bodies,
        old_backups,
    })
}

fn backup_ref(body: &Value) -> Result<BackupObjectRef> {
    let (backup_id, ciphertext_digest) = if body.get("ciphertext").is_some() {
        let full = serde_json::from_value::<arkret_sdk::KeyBackup>(body.clone())?;
        (full.backup_id, full.ciphertext_digest)
    } else {
        let summary = serde_json::from_value::<arkret_sdk::KeyBackupSummary>(body.clone())?;
        (summary.backup_id, summary.ciphertext_digest)
    };
    Ok(BackupObjectRef {
        backup_id,
        ciphertext_digest,
    })
}

#[cfg(test)]
mod rotation_resume_tests {
    use super::*;

    #[test]
    fn active_series_actor_core_uses_the_bound_full_signer_did() {
        let principal_did =
            Did::new("did:webvh:z6mkfixture:principal.example:webvh:1".to_owned()).unwrap();
        let principal = arkret_sdk::project_did_to_core_id(&principal_did).unwrap();

        let resolved = signer_did_for_principal(principal_did.as_str(), &principal).unwrap();

        assert_eq!(resolved, principal_did);
    }

    #[test]
    fn active_series_actor_rejects_a_signer_for_another_principal() {
        let principal = arkret_sdk::project_did_to_core_id(
            &Did::new("did:webvh:z6mkfixture:principal.example:webvh:1".to_owned()).unwrap(),
        )
        .unwrap();

        let error =
            signer_did_for_principal("did:webvh:z6mkother:principal.example:webvh:2", &principal)
                .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("does not project to the key-backup actor")
        );
    }

    /// Same shape as
    /// `recovery_flow::genesis_policy_uses_explicit_account_station_before_app_connect`:
    /// first enrollment authors the active-series pointer before `describe`
    /// installs the ambient authoring Station, so the builder must take the
    /// Station from the closed `AccountId` it is given and author under that
    /// account. The 2026-09-04 joint run stalled onboarding at exactly this
    /// step ("no authoring Station is selected") when only the policy half
    /// had been made explicit.
    #[test]
    fn active_series_event_uses_the_explicit_account_station_before_app_connect() {
        crate::operation::set_authoring_station_id(None);
        let principal_did = Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
        let account_id = arkret_sdk::AccountId::new(
            arkret_sdk::project_did_to_core_id(&principal_did).unwrap(),
            arkret_sdk::DidCoreId::new(
                "ak:did_core:webvh:z6mkfixture:onboarding-station.example".to_owned(),
            )
            .unwrap(),
        );
        let verification_method = format!("{principal_did}#founding-device");
        let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
            [9_u8; 32],
            principal_did.as_str(),
            verification_method.clone(),
        );
        let _signer_guard =
            crate::event_signer::ActiveSignerTestGuard::replace(Some(std::sync::Arc::new(signer)));
        let realm_id = arkret_sdk::RealmId::new(
            "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h".to_owned(),
        )
        .unwrap();
        let source_stream_commit_id = arkret_sdk::StreamCommitId::from_digest([7; 32]);
        let trust_anchor = ControllerBackupTrustAnchor {
            authorize_event_id: arkret_sdk::EventId::new(
                "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD".to_owned(),
            )
            .unwrap(),
            generation_ref: 1,
        };

        let operation = build_active_series_event(
            &realm_id,
            principal_did.as_str(),
            &account_id,
            BackupRotationKind::SecretStorage,
            "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
            1,
            &[],
            &source_stream_commit_id,
            &trust_anchor,
        )
        .unwrap();

        assert_eq!(
            operation.actor_id(),
            &arkret_sdk::ActorId::account(account_id.clone())
        );
        assert_eq!(
            operation.actor_id().fixed_route_service_id(),
            Some(&account_id.station_id)
        );
        assert_eq!(
            operation.payload()["source_commit_ref"]["stream_commit_id"],
            source_stream_commit_id.as_str()
        );
        assert_eq!(
            operation.payload()["source_commit_ref"]["device_generation"],
            1
        );
        assert!(operation.payload().get("source_ref").is_none());

        let other_account = arkret_sdk::AccountId::new(
            arkret_sdk::project_did_to_core_id(
                &Did::new("did:webvh:z6mkother:principal.example".to_owned()).unwrap(),
            )
            .unwrap(),
            account_id.station_id.clone(),
        );
        let error = build_active_series_event(
            &realm_id,
            principal_did.as_str(),
            &other_account,
            BackupRotationKind::SecretStorage,
            "ak:backup_series:01964137-1000-7000-8000-0000000000a1",
            1,
            &[],
            &source_stream_commit_id,
            &trust_anchor,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match the supplied account")
        );
    }

    #[tokio::test]
    async fn pending_rotation_index_round_trips_and_clears() {
        // pending_rotation_key resolves through the process-global
        // device-seed scope installed by activate().
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let store = garth::MemorySecureKeyStore::new();
        let user_store = crate::secure_key_store::UserLocalStore::new(
            arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
            ),
            arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000011".to_owned())
                .unwrap(),
        )
        .unwrap();
        user_store.activate();
        let target = "ak:device:01964137-0000-7000-8000-000000000022";
        let pending = PendingRotation {
            transaction_id: TransactionId::new(
                "ak:transaction:01964137-0000-7000-8000-000000000033",
            )
            .unwrap(),
            actor_id: "ak:did_core:webvh:z6mkfixture".to_owned(),
            current_device_id: "ak:device:01964137-0000-7000-8000-000000000011".to_owned(),
        };

        save_pending_rotation(&store, target, &pending)
            .await
            .unwrap();
        let restored = load_pending_rotation(&store, target).unwrap().unwrap();
        assert_eq!(restored.transaction_id, pending.transaction_id);
        assert_eq!(restored.actor_id, pending.actor_id);
        assert_eq!(restored.current_device_id, pending.current_device_id);

        clear_pending_rotation(&store, target).unwrap();
        clear_pending_rotation(&store, target).unwrap();
        assert!(load_pending_rotation(&store, target).unwrap().is_none());
    }
}
