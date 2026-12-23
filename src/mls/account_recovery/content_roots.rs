//! Independent HPKE root deposits bind the current recovery policy.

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
    Ok(Some(RecoveredPcr { originals, cleanup }))
}

/// Recover the roots referenced by authenticated originals in the admitted
/// local history. The deposit inventory may also contain unreferenced packets.
/// Membership, authorized original reads and fresh MLS state remain separate.
pub(crate) async fn restore_content_root_backups(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &arkret_sdk::DeviceId,
    material: &serde_json::Value,
    recovery_private_key: &[u8],
    policy: &arkret_sdk::RecoveryPolicySummary,
    local: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<usize> {
    restore_history(
        api,
        secure,
        account,
        device,
        material,
        recovery_private_key,
        policy,
        Some(local),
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
    local: Option<&crate::runtime::input::StateStoreHandle>,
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
    let mut restored = std::collections::BTreeSet::new();
    basis.check()?;
    let mut active = crate::mls::runtime::all_secret_storage_backups(material)
        .into_iter()
        .map(serde_json::from_value::<arkret_sdk::KeyBackup>)
        .collect::<Result<Vec<_>, _>>()?;
    for entry in material
        .get("backups")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let packet: arkret_sdk::KeyBackup = serde_json::from_value(entry.clone())?;
        if packet.backup_kind == arkret_sdk::BackupKind::ContentEpochRootDeposit {
            active.push(packet);
        }
    }
    let deposits =
        sidecar_deposits::unlock(api, &http, &state, device, &basis, &active, target).await?;
    let mut historical = None;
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
        let has_root = backup.contents.iter().any(|item| item.root_ref.is_some());
        let capture = backup
            .contents
            .iter()
            .any(|item| item.capture_segment.is_some());
        if !has_root && !capture {
            continue;
        }
        if backup.encryption.recipient_method
            != arkret_sdk::KeyBackupRecipientMethod::RecoveryPublicKey
            || backup.encryption.recipient_key_ref.as_deref() != Some(recipient.as_str())
        {
            continue;
        }
        let original_ref = backup
            .recovery_policy_ref
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing root policy"))?;
        if original_ref == &policy_ref {
            backup.validate_recovery_recipient(policy, backup.created_at)?;
        } else {
            if historical.is_none() {
                let principal = source.current_principal(account).await?;
                let pcr = garth::own_station_results::read_own_station_human_pcr_genesis(
                    &source, principal,
                )
                .await?;
                anyhow::ensure!(
                    pcr.realm()? == &state.control_realm_id,
                    "root policy PCR mismatch"
                );
                let index = pcr.recovery_policy_index().await?;
                historical = Some((pcr, index));
            }
            let (pcr, index) = historical.as_ref().unwrap();
            let id = index
                .get(original_ref)
                .ok_or_else(|| anyhow::anyhow!("root policy original unavailable"))?;
            let original = pcr.read_original(id).await?;
            let payload: arkret_models_crypto::RecoveryPolicySetPayload =
                serde_json::from_value(serde_json::to_value(&original.full()?.event.payload)?)?;
            backup.validate_recovery_recipient(&payload.value, backup.created_at)?;
            let expected = arkret_crypto::identity_root::x25519_public_multikey(&public);
            anyhow::ensure!(
                payload.value.methods.iter().any(|method| matches!(method,
                RecoveryMethod::RecoveryUnlock {keys} if keys.iter().any(|key|
                    key.backup_hpke.key_agreement_ref.as_str()==recipient.as_str()
                    && key.backup_hpke.public_key_multibase==expected))),
                "historical recipient key differs"
            );
        }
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
    if let Some(local) = local {
        let required = local.read(|store| -> anyhow::Result<_> {
            use arkret_event_draft::EventContentEnvelopesExt as _;
            anyhow::ensure!(store.active_authority().as_ref() == Some(account) && !store.current_reset_required(),
                "history recovery requires the admitted account view");
            let mut required = std::collections::BTreeMap::new();
            for realm in store.sync_joined_realm_ids() {
                for event in store.encrypted_originals_for(&realm) {
                    for slot in event.event_content_envelopes()? {
                        let arkret_models_crypto::EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                            slot.envelope.encryption_context;
                        for root in protection.root_refs {
                            required.entry(root).or_insert_with(|| event.event_id.clone());
                        }
                    }
                }
            }
            Ok(required)
        })?;
        for (root, event) in required {
            if !restored.contains(&root) && vault.root(&root).await?.is_none() {
                return Err(anyhow::Error::new(UnavailableHistoryItem::Root {
                    root,
                    event,
                }));
            }
        }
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
) -> anyhow::Result<String> {
    Ok(format!(
        "root:{}",
        arkret_sdk::canonical::canonical_sha256(&(root, policy, recipient))?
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
    if let Some(ids) = vault
        .confirmed_root_deposits(root, &policy_ref, recipients.keys())
        .await?
    {
        fence.check()?;
        return Ok(ids);
    }
    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    let principal = source.current_principal(account).await?;
    let stream_ref = arkret_sdk::StreamRef::Realm {
        realm_id: principal.value()?.principal_control_realm_id.clone(),
    };
    let trust = super::rotation_transaction::current_controller_backup_trust_anchor(
        &http,
        account,
        device.as_str(),
    )
    .await?;
    let tip = source
        .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
            stream_ref: stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::Before(None),
            limit: 1,
        })
        .await?;
    let [arkret_wire::CommittedEventView::Full(last)] = tip.value()?.committed_events.as_slice()
    else {
        anyhow::bail!("root deposit requires the full PCR head")
    };
    last.validate_shape()?;
    last.commit.validate_content_address()?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("root backup signer is unavailable"))?;
    let auth = api
        .key_backup_authorization_binding(account, &signer)
        .await?;
    anyhow::ensure!(
        last.commit.stream_ref == stream_ref
            && trust.generation_ref > 0
            && auth.device_id == *device
            && auth.device_authorize_event_id == trust.authorize_event_id
            && trust
                == super::rotation_transaction::current_controller_backup_trust_anchor(
                    &http,
                    account,
                    device.as_str(),
                )
                .await?,
        "root deposit authority changed across the PCR cut"
    );
    let cut = arkret_sdk::KeyBackupSourceCommitRef {
        stream_commit_id: last.commit.commit_id.clone(),
        device_generation_ref: trust.generation_ref,
    };
    for (recipient, public) in recipients {
        source.check_session()?;
        fence.check()?;
        let operation = root_backup_operation(&root.root_ref, &policy_ref, &recipient)?;
        let frozen = if let Some(frozen) = vault.frozen_backup(&operation).await? {
            frozen
        } else {
            let backup_id = garth::mls::backup_series::fresh_backup_id()?;
            let series_id = arkret_sdk::BackupSeriesId::new(backup_id.as_str().replacen(
                "ak:backup:",
                "ak:backup_series:",
                1,
            ))?;
            let draft = arkret_crypto::content_history::ContentRootBackupDraft {
                backup_id,
                actor_id: actor.clone(),
                created_at: now,
                expires_at: None,
                author: arkret_crypto::content_history::ContentRootBackupAuthor::Device {
                    binding: auth.clone(),
                    source: cut.clone(),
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
                series_sequence: 0,
                supersedes: None,
            };
            let sealed = draft.seal(vec![root.clone()], &public, |bytes| {
                signer
                    .sign_raw(bytes)
                    .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))
            })?;
            source.check_session()?;
            fence.check()?;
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
            .put_key_backup(frozen.backup_id.as_str(), frozen.clone(), None)
            .await?;
        fence.check()?;
        backups.push((frozen, accepted));
    }
    fence.check()?;
    vault
        .retain_backup_publication(root, &backups)
        .await
        .map_err(Into::into)
}

#[cfg(test)]
mod tests;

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
