//! Fresh HPKE root blocks use the existing native policy and active series.

use arkret_models_crypto::{ContentRootBackupEntry, RecoveryMethod};
use arkret_sdk::{AccountId, BackupId, EndpointId};
use garth::mls::content_roots::ContentRootVault;

mod cleanup;
mod progress;
mod sidecar_deposits;
pub(crate) use progress::{PersonalHistoryProgress, personal_history_progress};

#[derive(Debug, thiserror::Error)]
pub(crate) enum UnavailableHistoryItem {
    #[error("could not read personal recovery original {0}")]
    Original(arkret_sdk::EventId),
    #[error("could not read Blob {reference} for personal recovery original {event}")]
    Blob {
        reference: arkret_sdk::BlobRef,
        event: arkret_sdk::EventId,
    },
    #[error("no readable backup covers root {root} for personal recovery original {event}")]
    Root {
        root: arkret_sdk::Hash,
        event: arkret_sdk::EventId,
    },
}

pub(crate) struct RecoveredPcr {
    pub originals: u64,
    pub cleanup: anyhow::Result<()>,
    roots: std::collections::BTreeSet<arkret_sdk::Hash>,
}

/// A recovery authorization uses its own signed inventory and per-object
/// challenge even when the ordinary account-secret series is empty.
pub(crate) async fn restore_replacement_pcr(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    state: &crate::runtime::input::StateStoreHandle,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    private: &[u8],
) -> anyhow::Result<Option<RecoveredPcr>> {
    drive_replacement_pcr(api, secure, state, account, device, Some(private)).await
}

fn resume_key(account: &AccountId, device: &arkret_sdk::DeviceId) -> anyhow::Result<String> {
    Ok(format!(
        "content-history-checkpoint/v1/resume/{}",
        arkret_canonical::canonical_sha256(&(account, device))?
    ))
}

pub(crate) async fn has_recovery_resume_intent(
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<bool> {
    Ok(secure
        .read_secret_bytes_durable(&resume_key(account, device)?)
        .await?
        .is_some_and(|bytes| !bytes.is_empty()))
}

/// Resume only a recovery explicitly initiated by this device. The signed
/// pending original is retained before network submission; recovery words
/// are never stored or required again solely to finish scope cleanup.
pub(crate) async fn resume_replacement_pcr(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    state: &crate::runtime::input::StateStoreHandle,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<Option<RecoveredPcr>> {
    drive_replacement_pcr(api, secure, state, account, device, None).await
}

async fn drive_replacement_pcr(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    state: &crate::runtime::input::StateStoreHandle,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    private: Option<&[u8]>,
) -> anyhow::Result<Option<RecoveredPcr>> {
    use arkret_event_draft::EventPayloadExt as _;
    let key = resume_key(account, device)?;
    let held = secure.read_secret_bytes_durable(&key).await?;
    let resume = if private.is_none() {
        let Some(bytes) = held.as_ref().filter(|bytes| !bytes.is_empty()) else {
            return Ok(None);
        };
        Some(serde_json::from_slice::<arkret_sdk::Event>(bytes)?)
    } else {
        None
    };

    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    let trust = super::rotation_transaction::current_controller_backup_trust_anchor(
        &http,
        account,
        device.as_str(),
    )
    .await?;
    if let Some(original) = &resume {
        let pending = original.as_mls_history_recovery()?;
        if pending.replacement.authorization_event_ref != trust.authorize_event_id {
            if let Some(bytes) = held.as_ref() {
                secure
                    .compare_exchange_secret_bytes_durable(&key, Some(bytes.as_slice()), b"")
                    .await?;
            }
            return Ok(None);
        }
    }
    let principal = source.current_principal(account).await?;
    let pcr =
        garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal).await?;
    let Some(coverage) = pcr
        .replacement_coverage_durable(device, &trust.authorize_event_id, secure)
        .await?
    else {
        return Ok(None);
    };
    if let Some(private) = private {
        let policy = crate::recovery_flow::fetch_active_recovery_policy(api)
            .await?
            .ok_or_else(|| anyhow::anyhow!("replacement history has no active recovery policy"))?;
        let public = arkret_crypto::hpke::x25519_public_key(private)?;
        super::upload::active_recovery_backup_recipient(
            &policy,
            account,
            account.principal_id.as_str(),
            &public,
        )?;
    }
    let actor = arkret_sdk::ActorId::account(account.clone());
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    let vault = ContentRootVault::new(secure, &actor, &endpoint);
    let pending = arkret_models_crypto::ContentRecoveryCheckpoint {
        state: arkret_models_crypto::ContentRecoveryState::Pending,
        pcr_cut: coverage.inventory.pcr_cut.clone(),
        restored_event_count: 0,
        inventory_blob_ref: coverage.inventory_blob_ref.clone(),
        cleanup_blob_ref: None,
        replacement: coverage.inventory.replacement.clone(),
    };
    let freeze =
        async |checkpoint: arkret_models_crypto::ContentRecoveryCheckpoint| -> anyhow::Result<arkret_sdk::Event> {
            let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
                arkret_sdk::event_spec::MlsHistoryRecovery,
            >(
                arkret_sdk::ScopeRef::realm(pcr.realm()?.clone()),
                actor.clone(),
                arkret_models_crypto::HistoryRecoveryProgress::Endpoint(checkpoint),
            )
            .build_sdk_event("inkson")?;
            let authored = crate::event_submit::EventSubmitter::new(http.clone())
                .with_state_store(state.clone())
                .with_authority(account.clone())
                .author_for_direct_submission(&operation)
                .await?;
            Ok(vault.freeze_recovery_checkpoint(authored.event()).await?)
        };
    let publish = async |frozen: &arkret_sdk::Event| -> anyhow::Result<()> {
        crate::mls::history_exchange::publish(&source, state, frozen).await?;
        let original = pcr.read_original(&frozen.event_id).await.map_err(|_| {
            anyhow::Error::new(UnavailableHistoryItem::Original(frozen.event_id.clone()))
        })?;
        let accepted = original.full()?;
        anyhow::ensure!(
            accepted.event == *frozen,
            "accepted recovery checkpoint differs from frozen original"
        );
        use arkret_event_draft::EventPayloadExt as _;
        if frozen.as_mls_history_recovery()?.state
            == arkret_models_crypto::ContentRecoveryState::Ready
        {
            vault.retain_ready_checkpoint(accepted).await?;
        }
        Ok(())
    };
    // replacement_coverage independently authenticated every native PCR
    // original from position zero through this exact registered cut.
    let originals = coverage
        .inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("invalid verified PCR position"))?;
    anyhow::ensure!(
        trust
            == super::rotation_transaction::current_controller_backup_trust_anchor(
                &http,
                account,
                device.as_str()
            )
            .await?,
        "replacement authority changed during history recovery"
    );
    source.check_session()?;
    let cleanup = async {
        if progress::verified_ready(&pcr, &coverage, &vault, originals).await? {
            if let Some(bytes) = held.as_ref() {
                secure
                    .compare_exchange_secret_bytes_durable(&key, Some(bytes.as_slice()), b"")
                    .await?;
            }
            return Ok(());
        }
        let frozen = if let Some(original) = resume {
            anyhow::ensure!(
                original.as_mls_history_recovery()? == pending
                    && vault.freeze_recovery_checkpoint(&original).await? == original,
                "retained pending recovery differs from the verified current episode"
            );
            original
        } else {
            freeze(pending.clone()).await?
        };
        let bytes = arkret_canonical::canonical_json_bytes(&frozen)?;
        source.check_session()?;
        if private.is_some() {
            secure
                .compare_exchange_secret_bytes_durable(
                    &key,
                    held.as_ref().map(|bytes| bytes.as_slice()),
                    &bytes,
                )
                .await?;
        }
        let retained = secure
            .read_secret_bytes_durable(&key)
            .await?
            .ok_or_else(|| anyhow::anyhow!("pending recovery resume intent missing"))?;
        anyhow::ensure!(
            retained.as_slice() == bytes,
            "pending recovery resume intent changed"
        );
        publish(&frozen).await?;
        let (reference, _digest) =
            cleanup::verify(&source, state, &pcr, &coverage, &vault, secure).await?;
        let mut ready = pending;
        ready.state = arkret_models_crypto::ContentRecoveryState::Ready;
        ready.cleanup_blob_ref = Some(reference);
        ready.restored_event_count = originals;
        let ready = freeze(ready).await?;
        publish(&ready).await?;
        secure
            .compare_exchange_secret_bytes_durable(&key, Some(&bytes), b"")
            .await?;
        Ok(())
    }
    .await;
    Ok(Some(RecoveredPcr {
        originals,
        roots: std::collections::BTreeSet::new(),
        cleanup,
    }))
}

/// Import history keys from this holder's complete current backup series.
/// Membership, authorized original reads and fresh MLS state remain separate.
pub(crate) async fn restore_content_root_backups(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    material: &serde_json::Value,
    recovery_private_key: &[u8],
    policy: &arkret_sdk::RecoveryPolicySummary,
    replacement: Option<&RecoveredPcr>,
) -> anyhow::Result<usize> {
    restore_history(
        api,
        secure,
        account,
        device,
        material,
        recovery_private_key,
        policy,
        replacement,
        None,
    )
    .await
}

/// A selected private deposit is independently recoverable. Never install or
/// mark the Device checkpoint secret as recovered on the strength of this packet.
pub(crate) async fn restore_capture_segment(
    api: &crate::transport::TransportClient,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    target: &arkret_models_crypto::CallCaptureSegmentCoordinates,
    recovery_private_key: &[u8],
) -> anyhow::Result<()> {
    let material = super::restore::fetch_mls_restore_payload_with_unlock_proof(
        api,
        account.principal_id.as_str(),
        device.as_str(),
    )
    .await?;
    let policy = crate::recovery_flow::fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no active owner recovery policy"))?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    restore_history(
        api,
        secure.as_ref(),
        account,
        device,
        &material,
        recovery_private_key,
        &policy,
        None,
        Some(target),
    )
    .await?;
    Ok(())
}

fn confirmed_series_material(
    material: &serde_json::Value,
    account: &AccountId,
    target: Option<&arkret_models_crypto::CallCaptureSegmentCoordinates>,
) -> anyhow::Result<arkret_sdk::BackupActiveSeriesState> {
    super::restore::validate_backup_account(material, account, account.principal_id.as_str())?;
    let state = super::current_basis::state_from_payload(material)?;
    if target.is_some()
        && matches!(
            state.secret_storage,
            arkret_sdk::BackupActiveSeriesPointer::Absent {}
        )
    {
        anyhow::ensure!(
            material
                .get("backups")
                .and_then(serde_json::Value::as_array)
                .is_some_and(Vec::is_empty),
            "absent owner series cannot name active backups"
        );
    } else {
        super::restore::verify_active_backup_series(material, "secret_storage")?;
    }
    Ok(state)
}

async fn restore_history(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    material: &serde_json::Value,
    recovery_private_key: &[u8],
    policy: &arkret_sdk::RecoveryPolicySummary,
    replacement: Option<&RecoveredPcr>,
    target: Option<&arkret_models_crypto::CallCaptureSegmentCoordinates>,
) -> anyhow::Result<usize> {
    let state = confirmed_series_material(material, account, target)?;
    anyhow::ensure!(
        policy.account_id == *account,
        "root recovery policy belongs to another Account"
    );
    policy.validate_shape()?;
    let public = arkret_crypto::hpke::x25519_public_key(recovery_private_key)?;
    let (recipient, ..) = super::upload::active_recovery_backup_recipient(
        policy,
        account,
        account.principal_id.as_str(),
        &public,
    )?;
    let policy = policy.policy.as_ref().ok_or_else(|| {
        anyhow::anyhow!("root recovery policy omitted its recipient configuration")
    })?;
    policy.validate_shape()?;
    let basis = super::current_basis::ConfirmedBackupBasis::read(
        api,
        account,
        &state.control_realm_id,
        device.as_str(),
        Some(&state),
    )
    .await?;
    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    let actor = arkret_sdk::ActorId::account(account.clone());
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    let vault = ContentRootVault::new(secure, &actor, &endpoint);
    let policy_ref = arkret_models_crypto::RecoveryPolicyRef {
        policy_id: policy.policy_id.clone(),
        policy_revision: policy.policy_revision,
    };
    let mut required = std::collections::BTreeMap::<arkret_sdk::Hash, arkret_sdk::EventId>::new();
    let mut restored = replacement.map(|pcr| pcr.roots.clone()).unwrap_or_default();
    basis.check()?;
    let active = crate::mls::runtime::all_secret_storage_backups(material)
        .into_iter()
        .map(serde_json::from_value::<arkret_sdk::KeyBackup>)
        .collect::<Result<Vec<_>, _>>()?;
    let deposits =
        sidecar_deposits::unlock(api, &http, &state, device, &basis, &active, target).await?;
    let mut recovered_target = false;
    for (backup, deposit_key) in active
        .into_iter()
        .filter(|packet| target.is_none() || deposits.replacements.contains(&packet.backup_id))
        .map(|packet| (packet, None))
        .chain(
            deposits
                .originals
                .into_iter()
                .map(|(packet, key)| (packet, Some(key))),
        )
    {
        if let Some(coords) = target
            && !matches!(backup.contents.as_slice(),[item] if item.capture_segment.as_ref()==Some(coords))
        {
            continue;
        }
        backup.validate()?;
        let roots = backup
            .contents
            .iter()
            .filter_map(|item| {
                let root = arkret_wire::Hash::from(item.root_ref.clone()?);
                let event = item
                    .root_context
                    .as_ref()
                    .map(|ctx| ctx.group_state_ref.clone())
                    .unwrap_or_else(|| state.control_realm_id.event_id());
                Some((root, event))
            })
            .collect::<Vec<_>>();
        let capture = backup
            .contents
            .iter()
            .any(|item| item.capture_segment.is_some());
        if roots.is_empty() && !capture {
            continue;
        }
        for (root, event) in roots {
            required.entry(root).or_insert(event);
        }
        if backup.encryption.recipient_method
            != arkret_sdk::KeyBackupRecipientMethod::RecoveryPublicKey
            || backup.encryption.recipient_key_ref.as_deref() != Some(recipient.as_str())
            || backup.recovery_policy_ref.as_ref() != Some(&policy_ref)
        {
            continue;
        }
        backup.validate_recovery_recipient(policy, backup.created_at)?;
        let key = match deposit_key {
            Some(verified) => verified,
            None => {
                super::current_basis::verify_envelope_source(
                    &http,
                    &source,
                    account,
                    &state.control_realm_id,
                    &backup,
                )
                .await?
            }
        };
        basis.check()?;
        let signature = ed25519_dalek::Signature::from_slice(&arkret_sdk::base64url_decode(
            backup.signature_proof.signature.as_str(),
        )?)?;
        let verify = |bytes: &[u8], _proof: &arkret_models_crypto::KeyBackupSignatureProof| {
            key.verify_strict(bytes, &signature)
                .map_err(|error| arkret_crypto::Error::Protocol(error.to_string()))
        };
        if capture {
            let segment = arkret_crypto::content_history::open_call_capture_segment_backup(
                &backup,
                recovery_private_key,
                verify,
            )?;
            basis.check()?;
            source.check_session()?;
            if let Some(coords) = target {
                anyhow::ensure!(
                    &segment.coordinates() == coords,
                    "capture coordinates changed during unlock"
                );
                recovered_target = true;
            }
            vault.retain_capture_segment(&segment).await?;
            basis.check()?;
            continue;
        }
        let plaintext = arkret_crypto::content_history::open_content_root_backup(
            &backup,
            recovery_private_key,
            verify,
        )?;
        for item in plaintext.items {
            if let arkret_models_crypto::SecretStorageEntry::ContentRoot(root) = item {
                basis.check()?;
                source.check_session()?;
                vault.retain_root(&root).await?;
                basis.check()?;
                restored.insert(root.root_ref);
            }
        }
    }
    if let Some((missing_root, missing_event)) = required
        .into_iter()
        .find(|(root, _)| !restored.contains(root))
    {
        return Err(anyhow::Error::new(UnavailableHistoryItem::Root {
            root: missing_root,
            event: missing_event,
        }));
    }
    basis.check()?;
    source.check_session()?;
    anyhow::ensure!(
        target.is_none() || recovered_target,
        "no current recovery recipient for the selected capture"
    );
    Ok(restored.len())
}

fn root_backup_operation(
    root: &arkret_sdk::Hash,
    policy: &arkret_models_crypto::RecoveryPolicyRef,
    recipient: &str,
    series: Option<&arkret_sdk::BackupSeriesId>,
) -> anyhow::Result<String> {
    Ok(format!(
        "root:{}",
        arkret_sdk::canonical::canonical_sha256(&(root, policy, recipient, series))?
    ))
}

pub(crate) async fn ensure_content_root_backup(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    root: &ContentRootBackupEntry,
) -> anyhow::Result<Vec<BackupId>> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    anyhow::ensure!(
        fence.belongs_to_account(account) && fence.signer.device_id() == Some(device.as_str()),
        "root publication belongs to another active Account or Device"
    );
    let actor = arkret_sdk::ActorId::account(account.clone());
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    let vault = ContentRootVault::new(secure, &actor, &endpoint);
    vault.retain_root(root).await?;
    if let Some(backups) = vault.published_backup_refs(root).await? {
        fence.check()?;
        return Ok(backups);
    }
    let policy = crate::recovery_flow::fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("content root requires an accepted recovery policy"))?;
    policy.validate_shape()?;
    anyhow::ensure!(
        policy.account_id == *account,
        "content backup policy belongs to another Account"
    );
    let body = policy
        .policy
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("recovery policy omitted its key configuration"))?;
    body.validate_shape()?;
    let now = crate::clock::now_utc();
    let mut recipients = std::collections::BTreeMap::new();
    for method in &body.methods {
        let RecoveryMethod::RecoveryUnlock { keys } = method else {
            continue;
        };
        for entry in keys {
            let key = &entry.backup_hpke;
            if entry.not_before > now
                || entry.expires_at <= now
                || entry.revoked_at.is_some_and(|at| at <= now)
                || key.not_before > now
                || key.expires_at <= now
                || key.revoked_at.is_some_and(|at| at <= now)
                || !key
                    .hpke_suites
                    .contains(&arkret_sdk::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
            {
                continue;
            }
            let bytes = arkret_sdk::decode_multibase_base58btc(&key.public_key_multibase)?;
            let (codec, prefix) = arkret_sdk::decode_multicodec_varint(&bytes)
                .ok_or_else(|| anyhow::anyhow!("backup HPKE key has no multicodec"))?;
            anyhow::ensure!(
                codec == 0xec && bytes.len() == prefix + 32,
                "backup recipient is not an X25519 public key"
            );
            let public = bytes[prefix..].to_vec();
            let (reference, ..) = super::upload::active_recovery_backup_recipient(
                &policy,
                account,
                account.principal_id.as_str(),
                &public,
            )?;
            recipients.insert(reference, public);
        }
    }
    anyhow::ensure!(
        !recipients.is_empty(),
        "accepted policy has no currently usable root backup recipient"
    );
    let mut backups = Vec::new();
    let policy_ref = arkret_models_crypto::RecoveryPolicyRef {
        policy_id: policy.policy_id.clone(),
        policy_revision: policy.policy_revision,
    };
    for (recipient, public) in recipients {
        fence.check()?;
        let metadata = api.list_key_backups().await?;
        let current_basis = super::current_basis::ConfirmedBackupBasis::read(
            api,
            account,
            &metadata.active_series.control_realm_id,
            device.as_str(),
            None,
        )
        .await?;
        let series = current_basis.state()?.secret_storage.series_id().cloned();
        current_basis.check()?;
        let operation =
            root_backup_operation(&root.root_ref, &policy_ref, &recipient, series.as_ref())?;
        let mut existing = vault.frozen_backup(&operation).await?;
        if existing.is_none()
            && let Some(series) = &series
        {
            let initial = root_backup_operation(&root.root_ref, &policy_ref, &recipient, None)?;
            existing = vault
                .frozen_backup(&initial)
                .await?
                .filter(|backup| &backup.series_id == series);
        }
        let frozen = if let Some(frozen) = existing {
            anyhow::ensure!(
                series
                    .as_ref()
                    .is_none_or(|series| series == &frozen.series_id),
                "frozen root backup belongs to another active series"
            );
            frozen
        } else {
            let list =
                super::restore::fetch_mls_restore_payload(api, account.principal_id.as_str())
                    .await?;
            let state = super::current_basis::state_from_payload(&list)?;
            let previous = super::upload::fetch_active_series_tail(
                api,
                &list,
                account.principal_id.as_str(),
                device.as_str(),
                arkret_sdk::BackupRotationKind::SecretStorage,
            )
            .await?
            .map(serde_json::from_value::<arkret_sdk::KeyBackup>)
            .transpose()?;
            let basis = super::current_basis::ConfirmedBackupBasis::read(
                api,
                account,
                &state.control_realm_id,
                device.as_str(),
                Some(&state),
            )
            .await?;
            let signer = crate::event_signer::active_signer()
                .ok_or_else(|| anyhow::anyhow!("root backup signer is unavailable"))?;
            let auth = api
                .key_backup_authorization_binding(account, &signer)
                .await?;
            basis.check_auth(&auth)?;
            anyhow::ensure!(
                basis.state()?.secret_storage.series_id() == series.as_ref(),
                "root backup series changed while preparing its immutable package"
            );
            let (series_id, sequence, supersedes) = if let Some(previous) = previous {
                let digest = garth::mls::backup_series::series_supersedes_digest(&previous)?;
                (
                    previous.series_id,
                    previous
                        .series_sequence
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("backup series overflow"))?,
                    Some((previous.backup_id, digest)),
                )
            } else {
                anyhow::ensure!(
                    basis.state()?.secret_storage.series_id().is_none(),
                    "root backup active series has no verified predecessor"
                );
                (
                    arkret_sdk::BackupSeriesId::new(arkret_wire::new_prefixed_uuid7(
                        "ak:backup_series:",
                    ))?,
                    0,
                    None,
                )
            };
            let draft = arkret_crypto::content_history::ContentRootBackupDraft {
                backup_id: garth::mls::backup_series::fresh_backup_id()?,
                actor_id: actor.clone(),
                created_at: now,
                expires_at: None,
                author: arkret_crypto::content_history::ContentRootBackupAuthor::Device {
                    binding: auth,
                    source: basis.source_commit_ref()?,
                },
                recipient_key_ref: recipient.clone(),
                recovery_policy_ref: arkret_models_crypto::RecoveryPolicyRef {
                    policy_id: policy.policy_id.clone(),
                    policy_revision: policy.policy_revision,
                },
                domain_separation: arkret_sdk::KeyBackupDomainSeparation {
                    subdomain: "key_backup".into(),
                    aead_aad_extensions: Default::default(),
                },
                series_id,
                series_sequence: sequence,
                supersedes,
            };
            let sealed = draft.seal(vec![root.clone()], &public, |bytes| {
                signer
                    .sign_raw(bytes)
                    .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))
            })?;
            basis.check()?;
            vault.freeze_backup(&operation, &sealed).await?
        };
        frozen.validate()?;
        anyhow::ensure!(
            frozen.actor_id == actor
                && frozen.device_id.as_ref() == Some(device)
                && frozen.recovery_policy_ref.as_ref() == Some(&policy_ref)
                && frozen.encryption.recipient_key_ref.as_deref() == Some(recipient.as_str())
                && frozen.contents.len() == 1
                && frozen.contents[0]
                    .root_ref
                    .as_ref()
                    .map(|reference| reference.as_str())
                    == Some(root.root_ref.as_str())
                && frozen.contents[0].root_context.as_ref() == Some(&root.root_context),
            "frozen backup differs from its complete root publication intent"
        );
        fence.check()?;
        let accepted = api
            .put_key_backup(frozen.backup_id.as_str(), frozen.clone())
            .await?;
        anyhow::ensure!(
            accepted.backup_id == frozen.backup_id
                && accepted.ciphertext_digest == frozen.ciphertext_digest,
            "native root PUT acknowledgement differs from its exact envelope"
        );
        fence.check()?;
        let list = api.list_key_backups().await?;
        super::upload::ensure_initial_active_series(
            api,
            &list.active_series.control_realm_id,
            account,
            account.principal_id.as_str(),
            device.as_str(),
            arkret_sdk::BackupRotationKind::SecretStorage,
            frozen.series_id.as_str(),
        )
        .await?;
        backups.push((frozen, accepted));
    }
    fence.check()?;
    vault
        .retain_backup_publication(root, &backups)
        .await
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use arkret_crypto::content_history::{
        ContentRootBackupAuthor, ContentRootBackupDraft, open_content_root_backup,
    };
    use arkret_models_crypto::{KeyBackup, KeyBackupPlaintext, SecretStorageEntry};
    use ed25519_dalek::{Signer as _, Verifier as _};

    #[tokio::test]
    async fn recovery_resume_intent_remains_endpoint_scoped_and_clears_by_exact_cas() {
        use crate::secure_key_store::SecureKeyStore as _;
        let original = crate::test_support::AccountFixture::new("did:web:recovery.example").build();
        let other = crate::test_support::AccountFixture::new("did:web:other.example").build();
        let store = garth::MemorySecureKeyStore::new();
        let key = super::resume_key(&original.authority, &original.device_id).unwrap();
        assert!(
            !super::has_recovery_resume_intent(&store, &original.authority, &original.device_id)
                .await
                .unwrap()
        );
        let frozen = b"retained signed recovery checkpoint";
        assert!(
            store
                .compare_exchange_secret_bytes_durable(&key, None, frozen)
                .await
                .unwrap()
        );
        let reopened = store.clone();
        assert!(
            super::has_recovery_resume_intent(&reopened, &original.authority, &original.device_id)
                .await
                .unwrap()
        );
        assert!(
            !super::has_recovery_resume_intent(&reopened, &other.authority, &other.device_id)
                .await
                .unwrap()
        );
        assert!(
            !reopened
                .compare_exchange_secret_bytes_durable(&key, Some(b"stale"), b"")
                .await
                .unwrap()
        );
        assert!(
            super::has_recovery_resume_intent(&reopened, &original.authority, &original.device_id)
                .await
                .unwrap()
        );
        assert!(
            reopened
                .compare_exchange_secret_bytes_durable(&key, Some(frozen), b"")
                .await
                .unwrap()
        );
        assert!(
            !super::has_recovery_resume_intent(&store, &original.authority, &original.device_id)
                .await
                .unwrap()
        );
    }

    #[test]
    fn mnemonic_opens_fresh_root_blocks_but_retained_daily_secret_cannot() {
        // Construction-only regression: the fixture does not establish Native
        // authority, an accepted recovery policy or complete PCR coverage.
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let original: KeyBackup =
            serde_json::from_value(fixture["root_backup"]["envelope"].clone()).unwrap();
        let bag: KeyBackupPlaintext =
            serde_json::from_value(fixture["root_backup"]["plaintext"].clone()).unwrap();
        let roots = bag
            .items
            .iter()
            .map(|entry| match entry {
                SecretStorageEntry::ContentRoot(root) => root.clone(),
                _ => panic!("root-only fixture"),
            })
            .collect::<Vec<_>>();
        let mnemonic = fixture["hpke_grant"]["mnemonic"].as_str().unwrap();
        let (recovered_private, public) =
            crate::hpke_backup::derive_recovery_keypair_from_recovery_key(mnemonic).unwrap();
        let (wrong_private, _) = crate::hpke_backup::derive_recovery_keypair_from_recovery_key(
            &crate::recovery_crypto::format_recovery_key(&[19; 32]),
        )
        .unwrap();
        let retained_daily_secret =
            crate::recovery_crypto::derive_vault_kek(b"former-device-account-checkpoint-secret")
                .unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let draft = ContentRootBackupDraft {
            backup_id: original.backup_id,
            actor_id: original.actor_id,
            created_at: original.created_at,
            expires_at: original.expires_at.flatten(),
            author: ContentRootBackupAuthor::Device {
                binding: arkret_crypto::backup::KeyBackupAuthorizationBinding {
                    device_id: original.signature_proof.device_id.unwrap(),
                    verification_method: original.signature_proof.verification_method,
                    signature_algorithm: original.signature_proof.signature_algorithm,
                    device_authorize_event_id: original
                        .signature_proof
                        .device_authorize_event_id
                        .unwrap(),
                },
                source: original.source_commit_ref.unwrap(),
            },
            recipient_key_ref: original.encryption.recipient_key_ref.unwrap(),
            recovery_policy_ref: original.recovery_policy_ref.unwrap(),
            domain_separation: original.domain_separation,
            series_id: original.series_id,
            series_sequence: original.series_sequence,
            supersedes: original.supersedes_id.zip(original.supersedes_digest),
        };
        let seal = || {
            draft
                .clone()
                .seal(roots.clone(), &public, |bytes| {
                    Ok(signing.sign(bytes).to_bytes().to_vec())
                })
                .unwrap()
        };
        let first = seal();
        let mut successor = draft.clone();
        successor.backup_id = garth::mls::backup_series::fresh_backup_id().unwrap();
        successor.series_id =
            arkret_sdk::BackupSeriesId::new(arkret_wire::new_prefixed_uuid7("ak:backup_series:"))
                .unwrap();
        successor.series_sequence = 0;
        successor.supersedes = None;
        let second = successor
            .clone()
            .seal(roots.clone(), &public, |bytes| {
                Ok(signing.sign(bytes).to_bytes().to_vec())
            })
            .unwrap();
        let operation = |series| {
            super::root_backup_operation(
                &roots[0].root_ref,
                &draft.recovery_policy_ref,
                &draft.recipient_key_ref,
                series,
            )
            .unwrap()
        };
        assert_eq!(
            operation(Some(&draft.series_id)),
            operation(Some(&draft.series_id))
        );
        assert_ne!(operation(None), operation(Some(&draft.series_id)));
        assert_ne!(
            operation(Some(&draft.series_id)),
            operation(Some(&successor.series_id))
        );
        assert_ne!(first.encryption.aead.enc, second.encryption.aead.enc);
        assert_ne!(first.ciphertext, second.ciphertext);
        for backup in [first, second] {
            let verify = |bytes: &[u8], proof: &arkret_models_crypto::KeyBackupSignatureProof| {
                let signature = ed25519_dalek::Signature::from_slice(
                    &arkret_sdk::canonical::base64url_decode(proof.signature.as_str())?,
                )
                .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))?;
                signing
                    .verifying_key()
                    .verify(bytes, &signature)
                    .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))
            };
            let recovered = open_content_root_backup(&backup, &recovered_private, verify).unwrap();
            assert_eq!(
                serde_json::to_value(&recovered.items).unwrap(),
                serde_json::to_value(&bag.items).unwrap()
            );
            assert!(open_content_root_backup(&backup, &wrong_private, verify).is_err());
            assert!(open_content_root_backup(&backup, &retained_daily_secret.key, verify).is_err());
        }
    }
}

#[test]
fn independent_capture_unlock_uses_the_confirmed_absent_owner_series() {
    use ed25519_dalek::{Signature, VerifyingKey};
    let data =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let (private, _) = crate::hpke_backup::derive_recovery_keypair_from_recovery_key(
        data["hpke_grant"]["mnemonic"].as_str().unwrap(),
    )
    .unwrap();
    let samples = data["sidecar_capture_deposits"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    for sample in samples {
        let response: arkret_models_applet::KeysBackupsUnlockResponseBody =
            serde_json::from_value(sample["response"].clone()).unwrap();
        let arkret_models_applet::KeysBackupsUnlockResponseBody::Sidecar(receipt) = response else {
            panic!("missing Agent deposit")
        };
        let backup = &receipt.backup;
        let account = backup.actor_id.as_account_id().unwrap();
        let coords = backup.contents[0].capture_segment.as_ref().unwrap();
        let current = arkret_sdk::BackupActiveSeriesState {
            account_id: account.clone(),
            control_realm_id: arkret_sdk::RealmId::from_event_id(
                &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [42; 32]),
            ),
            authority_commit_id: arkret_wire::StreamCommitId::from_digest([7; 32]),
            secret_storage: arkret_sdk::BackupActiveSeriesPointer::Absent {},
        };
        let empty = serde_json::json!({"active_series":current,"backups":[]});
        assert_eq!(
            confirmed_series_material(&empty, account, Some(coords)).unwrap(),
            current
        );
        arkret_sdk::http_client::verify_sidecar_deposit(&receipt).unwrap();
        let key = VerifyingKey::from_bytes(
            arkret_sdk::base64url_decode(receipt.deposit_signer_key.public_key_base64url.as_str())
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let recovered = arkret_crypto::content_history::open_call_capture_segment_backup(
            backup,
            &private,
            |bytes, proof| {
                let signature = Signature::from_slice(
                    &arkret_sdk::base64url_decode(proof.signature.as_str()).unwrap(),
                )
                .unwrap();
                key.verify_strict(bytes, &signature)
                    .map_err(|error| arkret_crypto::Error::Protocol(error.to_string()))
            },
        )
        .unwrap();
        assert_eq!(recovered.coordinates(), *coords);
    }
}
