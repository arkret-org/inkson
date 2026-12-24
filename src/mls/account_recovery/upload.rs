//! Backup / rotation upload flow and superseded-backup cleanup.

use anyhow::{Context as _, Result, anyhow};
use arkret_sdk::BackupKind;
use garth::mls::backup_series::fresh_backup_id;
use serde_json::Value;

use super::restore::fetch_mls_restore_payload;
use crate::recovery_crypto::derive_vault_kek;

fn passphrase_is_blank(passphrase: &[u8]) -> bool {
    passphrase.is_empty()
        || std::str::from_utf8(passphrase)
            .map(|text| text.trim().is_empty())
            .unwrap_or(false)
}

#[cfg(test)]
fn key_backup_source_commit_ref(
    stream_commit_id: arkret_sdk::StreamCommitId,
    device_generation_ref: u64,
) -> Result<arkret_sdk::KeyBackupSourceCommitRef> {
    if device_generation_ref == 0 {
        return Err(anyhow!(
            "key backup source_commit_ref device generation must be positive"
        ));
    }
    Ok(arkret_sdk::KeyBackupSourceCommitRef {
        stream_commit_id,
        device_generation_ref,
    })
}

fn typed_backup_predecessor(previous: &Value) -> Result<arkret_sdk::KeyBackup> {
    serde_json::from_value(previous.clone())
        .map_err(|error| anyhow!("typed key backup predecessor: {error}"))
}

pub(super) fn active_recovery_backup_recipient(
    policy: &arkret_sdk::RecoveryPolicySummary,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    recovery_public_key: &[u8],
) -> Result<(String, String, u64)> {
    let actor_id = crate::mls_api_helpers::principal_core_id(actor_id)?;
    if actor_id != authority.principal_id {
        return Err(anyhow!("backup signer does not match the supplied account"));
    }
    if policy.account_id != *authority {
        return Err(anyhow!(
            "active recovery policy belongs to a different account"
        ));
    }
    let body = policy
        .policy
        .as_ref()
        .ok_or_else(|| anyhow!("active recovery policy omitted its signed key configuration"))?;
    policy.validate_shape()?;
    body.validate_shape()?;
    if body.policy_id != policy.policy_id
        || body.account_id != policy.account_id
        || body.policy_revision != policy.policy_revision
    {
        return Err(anyhow!(
            "active recovery policy summary does not match its signed policy body"
        ));
    }
    let raw: &[u8; 32] = recovery_public_key
        .try_into()
        .map_err(|_| anyhow!("recovery public key must contain exactly 32 bytes"))?;
    let multikey = arkret_crypto::identity_root::x25519_public_multikey(raw);
    let now = crate::clock::now_utc();
    if body.not_before.is_some_and(|not_before| now < not_before)
        || body.expires_at.is_some_and(|expires_at| now >= expires_at)
    {
        return Err(anyhow!(
            "active recovery policy is outside its validity interval"
        ));
    }
    let matches = body
        .methods
        .iter()
        .filter_map(|method| match method {
            arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => Some(keys.as_slice()),
            _ => None,
        })
        .flatten()
        .filter(|entry| {
            let agreement = &entry.backup_hpke;
            entry.not_before <= now
                && now < entry.expires_at
                && entry.revoked_at.is_none_or(|revoked_at| now < revoked_at)
                && agreement.public_key_multibase == multikey
                && agreement.not_before <= now
                && now < agreement.expires_at
                && agreement
                    .revoked_at
                    .is_none_or(|revoked_at| now < revoked_at)
                && agreement
                    .hpke_suites
                    .contains(&arkret_sdk::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
        })
        .collect::<Vec<_>>();
    let [entry] = matches.as_slice() else {
        return Err(anyhow!(
            "recovery public key must uniquely match one active backup-HPKE agreement in the accepted policy"
        ));
    };
    Ok((
        entry.backup_hpke.key_agreement_ref.to_string(),
        policy.policy_id.to_string(),
        policy.policy_revision,
    ))
}

fn ordered_active_summaries(
    list: &arkret_sdk::KeysBackupsPage,
    backup_kind: arkret_sdk::BackupKind,
) -> Result<Vec<&arkret_sdk::KeyBackupSummary>> {
    let Some(series_id) = list.active_series.secret_storage.series_id() else {
        // Absent is the Station's current result. Orphan inventory cannot
        // select a predecessor or prevent a fresh version-one initialization.
        return Ok(Vec::new());
    };
    anyhow::ensure!(
        !list.has_more && list.next_cursor.is_none(),
        "backup predecessor inventory is incomplete"
    );
    let mut summaries = list
        .backups
        .iter()
        .filter(|row| row.backup_kind == backup_kind && &row.series_id == series_id)
        .collect::<Vec<_>>();
    anyhow::ensure!(
        !summaries.is_empty(),
        "confirmed active backup series has no envelopes"
    );
    anyhow::ensure!(
        summaries.len() <= 4096 && serde_json::to_vec(&summaries)?.len() <= 8 * 1024 * 1024,
        "active backup series exceeds this device's recovery metadata budget"
    );
    summaries.sort_by_key(|row| row.series_sequence);
    let actor = arkret_sdk::ActorId::account(list.active_series.account_id.clone());
    let mut ids = std::collections::BTreeSet::new();
    for (index, row) in summaries.iter().enumerate() {
        anyhow::ensure!(
            row.actor_id == actor,
            "backup predecessor has another complete Account actor"
        );
        anyhow::ensure!(
            row.series_sequence == index as u64 && ids.insert(row.backup_id.clone()),
            "backup predecessor chain has duplicate sequence, gap or fork"
        );
        if index == 0 {
            anyhow::ensure!(
                row.supersedes_id.is_none() && row.supersedes_digest.is_none(),
                "backup series root has a predecessor"
            );
        } else {
            anyhow::ensure!(
                row.supersedes_id.as_ref() == Some(&summaries[index - 1].backup_id)
                    && row.supersedes_digest.is_some(),
                "backup predecessor chain has a broken link"
            );
        }
    }
    Ok(summaries)
}

fn verified_full_tail<'a>(
    bodies: &'a [arkret_sdk::KeyBackup],
    summaries: &[&arkret_sdk::KeyBackupSummary],
) -> Result<&'a arkret_sdk::KeyBackup> {
    anyhow::ensure!(
        bodies.len() == summaries.len() && !bodies.is_empty(),
        "backup full chain is incomplete"
    );
    for (body, summary) in bodies.iter().zip(summaries) {
        anyhow::ensure!(
            crate::key_backup::backup_matches_summary(body, summary),
            "backup full envelope differs from its exact listed summary"
        );
    }
    let tail = bodies
        .last()
        .ok_or_else(|| anyhow!("backup full chain has no tail"))?;
    // The ordered complete candidate set bounds series_sequence before the shared
    // verifier walks every canonical supersedes digest back to its root.
    garth::mls::backup_series::verify_series_chain(tail, bodies)?;
    Ok(tail)
}

fn ensure_current_tail_signer(
    signer: &std::sync::Arc<crate::event_signer::InksonEventSigner>,
) -> Result<()> {
    let current = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active backup signer was removed"))?;
    anyhow::ensure!(
        std::sync::Arc::ptr_eq(signer, &current),
        "active backup signer was replaced"
    );
    Ok(())
}

// Keep the original encrypted envelope separately from unlock receipts. It is
// only a local source of bytes when appending to the confirmed active series,
// never proof of publication, an unlock grant, or a recovery-session result.
fn uploaded_link_key(
    scope: &crate::secure_key_store::UserLocalStore,
    id: &arkret_sdk::BackupId,
) -> String {
    scope.secret_key(&format!("key_backup.uploaded_link.v1.{}", id.as_str()))
}

pub(super) async fn remember_uploaded_link(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    account: &arkret_sdk::AccountId,
    device: &str,
    body: &arkret_sdk::KeyBackup,
    accepted: &arkret_sdk::KeysBackupsReplaceResponseBody,
) -> Result<()> {
    anyhow::ensure!(
        accepted.backup_id == body.backup_id
            && accepted.ciphertext_digest == body.ciphertext_digest,
        "backup PUT acknowledgement differs from its exact envelope"
    );
    let scope = crate::secure_key_store::UserLocalStore::new(
        account.clone(),
        arkret_sdk::DeviceId::new(device.to_owned())?,
    )?;
    anyhow::ensure!(
        body.actor_id.as_account_id() == Some(account)
            && body.signature_proof.device_id.as_ref() == Some(scope.device_id()),
        "uploaded backup does not belong to this Account and Device"
    );
    let key = uploaded_link_key(&scope, &body.backup_id);
    // A local cache failure cannot undo an accepted PUT. The next append
    // will obtain the link via the normal holder-bound unlock path instead.
    if store
        .store_secret_durable(&key, &serde_json::to_string(body)?)
        .await
        .is_err()
    {
        tracing::warn!("could not retain encrypted backup predecessor locally");
    }
    Ok(())
}

async fn predecessor_bytes(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    scope: &crate::secure_key_store::UserLocalStore,
    summary: &arkret_sdk::KeyBackupSummary,
    unlock: impl Future<Output = Result<Value>>,
) -> Result<Value> {
    // Another tab may have appended the link after this tab loaded its store.
    let key = uploaded_link_key(scope, &summary.backup_id);
    if let Some(saved) = store.read_secret_bytes_durable(&key).await? {
        let body: arkret_sdk::KeyBackup = serde_json::from_slice(saved.as_slice())?;
        anyhow::ensure!(
            body.actor_id.as_account_id() == Some(scope.authority())
                && body.signature_proof.device_id.as_ref() == Some(scope.device_id())
                && crate::key_backup::backup_matches_summary(&body, summary),
            "saved backup predecessor differs from device or current metadata"
        );
        return Ok(serde_json::to_value(body)?);
    }
    unlock.await
}

pub(super) async fn fetch_active_series_tail(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    api: &crate::transport::TransportClient,
    list_payload: &Value,
    actor_id: &str,
    device_id: &str,
    backup_kind: BackupKind,
) -> Result<Option<Value>> {
    let class = backup_kind;
    let list: arkret_sdk::KeysBackupsPage = serde_json::from_value(list_payload.clone())?;
    anyhow::ensure!(
        crate::mls_api_helpers::principal_core_id(actor_id)?
            == list.active_series.account_id.principal_id,
        "backup predecessor principal differs from the confirmed Account"
    );
    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    super::current_basis::read_list_with_source(
        &http,
        &source,
        &list.active_series.account_id,
        &list.active_series.control_realm_id,
        Some(&list.active_series),
    )
    .await?;
    let summaries = ordered_active_summaries(&list, class)?;
    if summaries.is_empty() {
        return Ok(None);
    }
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active device signer is required"))?;
    anyhow::ensure!(
        signer.device_id() == Some(device_id),
        "backup predecessor signer has another device"
    );
    let scope = crate::secure_key_store::UserLocalStore::new(
        list.active_series.account_id.clone(),
        arkret_sdk::DeviceId::new(device_id.to_owned())?,
    )?;
    let mut bodies = Vec::with_capacity(summaries.len());
    let mut bytes = 0usize;
    for summary in &summaries {
        source.check_session()?;
        ensure_current_tail_signer(&signer)?;
        let metadata = serde_json::to_value(summary)?;
        let unlock = crate::key_backup::fetch_key_backup_with_device_unlock_proof_retrying(
            api,
            &metadata,
            actor_id,
            device_id,
            Some(&signer),
        );
        let value = predecessor_bytes(store, &scope, summary, unlock).await?;
        source.check_session()?;
        ensure_current_tail_signer(&signer)?;
        bytes = bytes.saturating_add(serde_json::to_vec(&value)?.len());
        anyhow::ensure!(
            bytes <= 8 * 1024 * 1024,
            "active backup full chain exceeds this device's recovery material budget"
        );
        let body = serde_json::from_value::<arkret_sdk::KeyBackup>(value)?;
        super::current_basis::verify_envelope_source(
            &http,
            &source,
            &list.active_series.account_id,
            &list.active_series.control_realm_id,
            &body,
        )
        .await?;
        ensure_current_tail_signer(&signer)?;
        bodies.push(body);
    }
    let tail = verified_full_tail(&bodies, &summaries)?;
    super::current_basis::read_list_with_source(
        &http,
        &source,
        &list.active_series.account_id,
        &list.active_series.control_realm_id,
        Some(&list.active_series),
    )
    .await?;
    source.check_session()?;
    Ok(Some(serde_json::to_value(tail)?))
}

/// A per-device retry receipt contains only the formerly active series and
/// an idempotency key. The signed revocation never depends on these writes.
struct SeriesCleanup<'a> {
    store: &'a dyn crate::secure_key_store::SecureKeyStore,
    key: String,
}
impl<'a> SeriesCleanup<'a> {
    fn new(
        store: &'a dyn crate::secure_key_store::SecureKeyStore,
        authority: &arkret_sdk::AccountId,
        device: &str,
    ) -> Result<Self> {
        let scope = crate::secure_key_store::UserLocalStore::new(
            authority.clone(),
            arkret_sdk::DeviceId::new(device.to_owned())?,
        )?;
        Ok(Self {
            store,
            key: scope.secret_key("key_backup.superseded_secret_storage.v1"),
        })
    }

    async fn erase_retained(
        api: &crate::transport::TransportClient,
        basis: &super::current_basis::ConfirmedBackupBasis,
        limit: usize,
    ) -> Result<()> {
        let arkret_sdk::BackupActiveSeriesPointer::Active {
            retained_superseded_series_ids,
            ..
        } = &basis.state()?.secret_storage
        else {
            return Ok(());
        };
        for id in retained_superseded_series_ids.iter().take(limit) {
            basis.check()?;
            let request = arkret_models_crypto::KeysBackupsEraseRequestBody::SupersededSeries {
                request_id: arkret_sdk::RequestId::new(arkret_wire::new_prefixed_uuid7(
                    "ak:request:",
                ))
                .map_err(anyhow::Error::msg)?,
                superseded_series_id: id.clone(),
                reason: None,
            };
            api.erase_key_backup(&request).await?;
            basis.check()?;
        }
        Ok(())
    }

    /// A new Device has no local cleanup receipt. The authoritative pointer
    /// still exposes every predecessor. Refresh the list after any possible
    /// erasure so a following upload never compares against its own old cut.
    async fn prepare_upload(
        &self,
        api: &crate::transport::TransportClient,
        authority: &arkret_sdk::AccountId,
        realm: &arkret_sdk::RealmId,
        actor: &str,
        device: &str,
    ) -> Result<(serde_json::Value, arkret_sdk::BackupActiveSeriesState, bool)> {
        let mut list = fetch_mls_restore_payload(api, actor).await?;
        let mut state = super::current_basis::state_from_payload(&list)?;
        let replacing = self
            .needs_switch(api, &state, authority, realm, device)
            .await?;
        if !replacing
            && matches!(&state.secret_storage,
            arkret_sdk::BackupActiveSeriesPointer::Active { retained_superseded_series_ids, .. }
            if !retained_superseded_series_ids.is_empty())
        {
            let current = super::current_basis::ConfirmedBackupBasis::read(
                api, authority, realm, device, None,
            )
            .await?;
            Self::erase_retained(api, &current, 64).await?;
            list = fetch_mls_restore_payload(api, actor).await?;
            state = super::current_basis::state_from_payload(&list)?;
        }
        Ok((list, state, replacing))
    }

    async fn needs_switch(
        &self,
        api: &crate::transport::TransportClient,
        state: &arkret_sdk::BackupActiveSeriesState,
        authority: &arkret_sdk::AccountId,
        realm: &arkret_sdk::RealmId,
        device: &str,
    ) -> Result<bool> {
        let Some(raw) = self.store.read_secret_bytes_durable(&self.key).await? else {
            return Ok(false);
        };
        let Some(request) = serde_json::from_slice::<
            Option<arkret_models_crypto::KeysBackupsEraseRequestBody>,
        >(raw.as_slice())?
        else {
            return Ok(false);
        };
        let arkret_models_crypto::KeysBackupsEraseRequestBody::SupersededSeries {
            superseded_series_id,
            ..
        } = &request
        else {
            anyhow::bail!("unexpected package erase in series cleanup")
        };
        anyhow::ensure!(
            state.account_id == *authority && state.control_realm_id == *realm,
            "backup cleanup account changed"
        );
        let active = state
            .secret_storage
            .series_id()
            .context("the active series disappeared")?;
        if active == superseded_series_id {
            return Ok(true);
        }
        let confirmed = super::current_basis::ConfirmedBackupBasis::read(
            api,
            authority,
            realm,
            device,
            Some(state),
        )
        .await?;
        confirmed.check()?;
        api.erase_key_backup(&request).await?;
        confirmed.check()?;
        // Keep a tombstone so that a late erase response cannot clear a newer revocation.
        if !self
            .store
            .compare_exchange_secret_bytes_durable(&self.key, Some(raw.as_slice()), b"null")
            .await?
        {
            anyhow::ensure!(
                self.store
                    .read_secret_bytes_durable(&self.key)
                    .await?
                    .is_some_and(|v| v.as_slice() == b"null"),
                "another revocation needs backup cleanup"
            );
        }
        Ok(false)
    }

    async fn activate(
        &self,
        api: &crate::transport::TransportClient,
        basis: &super::current_basis::ConfirmedBackupBasis,
        body: &arkret_sdk::KeyBackup,
        actor: &str,
        device: &str,
    ) -> Result<()> {
        let prior = basis.state()?;
        anyhow::ensure!(
            body.backup_kind == BackupKind::SecretStorage
                && body.series_sequence == 0
                && body.actor_id.as_account_id() == Some(&prior.account_id)
                && prior
                    .secret_storage
                    .series_id()
                    .is_some_and(|id| id != &body.series_id),
            "replacement must begin a fresh series"
        );
        let mut refreshed = None;
        if matches!(&prior.secret_storage, arkret_sdk::BackupActiveSeriesPointer::Active {
            retained_superseded_series_ids, .. } if retained_superseded_series_ids.len() == 64)
        {
            Self::erase_retained(api, basis, 1).await?;
            refreshed = Some(
                super::current_basis::ConfirmedBackupBasis::read(
                    api,
                    &prior.account_id,
                    &prior.control_realm_id,
                    device,
                    None,
                )
                .await?,
            );
        }
        let mut retried = false;
        let outcome = loop {
            let current = refreshed.as_ref().unwrap_or(basis);
            let state = current.state()?;
            anyhow::ensure!(
                state.secret_storage.series_id() == prior.secret_storage.series_id(),
                "another device switched the backup series"
            );
            let operation = super::device_revoke::build_active_series_event(
                &state.control_realm_id,
                actor,
                &state.account_id,
                BackupKind::SecretStorage,
                body.series_id.as_str(),
                &state.secret_storage,
                &state.authority_commit_id,
                current.trust_anchor()?,
            )?;
            match api.event_submitter()?.submit_sdk_event(&operation).await {
                Err(error) if !retried => {
                    let reason = crate::ephemeral::authority_rejection_reason(&error)
                        .map(arkret_wire::ReasonCode::from_wire)
                        .or_else(|| error.downcast_ref::<arkret_sdk::http_client::Error>()
                            .and_then(|e| e.reason_code()));
                    let Some(recovery) = reason.as_ref().and_then(arkret_sdk::BackupSwitchRecovery::from_reason) else {
                        return Err(error);
                    };
                    retried = true;
                    let read = || super::current_basis::ConfirmedBackupBasis::read(
                        api, &prior.account_id, &prior.control_realm_id, device, None,
                    );
                    let mut latest = read().await?;
                    if recovery == arkret_sdk::BackupSwitchRecovery::EraseThenReread {
                        let pointer = &latest.state()?.secret_storage;
                        anyhow::ensure!(pointer.series_id() == prior.secret_storage.series_id(),
                            "another device switched the backup series");
                        if matches!(pointer, arkret_sdk::BackupActiveSeriesPointer::Active {
                            retained_superseded_series_ids, .. } if retained_superseded_series_ids.len() == 64) {
                            Self::erase_retained(api, &latest, 1).await?;
                            latest = read().await?;
                        }
                    }
                    refreshed = Some(latest);
                }
                result => break result?,
            }
        };
        let commit = outcome
            .commit
            .context("backup pointer switch not confirmed")?;
        basis.check()?;
        let after = super::current_basis::ConfirmedBackupBasis::read(
            api,
            &prior.account_id,
            &prior.control_realm_id,
            device,
            None,
        )
        .await?;
        let state = after.state()?;
        anyhow::ensure!(
            matches!(&state.secret_storage,arkret_sdk::BackupActiveSeriesPointer::Active{current_commit_id,active_series_id,..} if current_commit_id==&commit.commit_id && active_series_id==&body.series_id),
            "replacement pointer no longer current"
        );
        anyhow::ensure!(
            !self
                .needs_switch(
                    api,
                    state,
                    &prior.account_id,
                    &prior.control_realm_id,
                    device
                )
                .await?,
            "old backup still active"
        );
        // A fresh read excludes the just-erased series and discovers every
        // predecessor left by other devices, including before this pairing.
        let retained = super::current_basis::ConfirmedBackupBasis::read(
            api,
            &prior.account_id,
            &prior.control_realm_id,
            device,
            None,
        )
        .await?;
        Self::erase_retained(api, &retained, 64).await?;
        Ok(())
    }
}

pub(crate) async fn refresh_after_revoke(
    api: &crate::transport::TransportClient,
    authority: &arkret_sdk::AccountId,
    device: &str,
    public: Option<&[u8]>,
) -> Result<()> {
    let realm = crate::identity::principal_control::resolve_accepted_for_authority(
        &api.sdk_http_client()?,
        authority,
    )
    .await?;
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let cleanup = SeriesCleanup::new(store.as_ref(), authority, device)?;
    let basis =
        super::current_basis::ConfirmedBackupBasis::read(api, authority, &realm, device, None)
            .await?;
    let state = basis.state()?;
    let Some(active) = state.secret_storage.series_id() else {
        return Ok(());
    };
    let request = arkret_models_crypto::KeysBackupsEraseRequestBody::SupersededSeries {
        request_id: arkret_sdk::RequestId::new(arkret_wire::new_prefixed_uuid7("ak:request:"))
            .map_err(anyhow::Error::msg)?,
        superseded_series_id: active.clone(),
        reason: None,
    };
    let bytes = serde_json::to_vec(&request)?;
    if !cleanup
        .needs_switch(api, state, authority, &realm, device)
        .await?
    {
        let previous = store.read_secret_bytes_durable(&cleanup.key).await?;
        let expected = previous.as_ref().map(|value| value.as_slice());
        anyhow::ensure!(
            expected.is_none_or(|s| s == b"null")
                && store
                    .compare_exchange_secret_bytes_durable(&cleanup.key, expected, &bytes)
                    .await?,
            "a concurrent refresh is already pending"
        );
    }
    basis.check()?;
    let public = public.context("confirmed recovery material required to refresh the backup")?;
    upload_mls_account_secret_backup_with_recovery_public_key(
        api,
        store.as_ref(),
        authority,
        &realm,
        authority.principal_id.as_str(),
        device,
        public,
    )
    .await?;
    anyhow::ensure!(
        store
            .read_secret_bytes_durable(&cleanup.key)
            .await?
            .is_some_and(|v| v.as_slice() == b"null"),
        "backup refresh still pending"
    );
    Ok(())
}

/// Freeze the encrypted first link and its signed PCR pointer before network IO.
/// Both are scoped to the same local Device. Never regenerate either on retry.
struct InitialUpload<'a> {
    store: &'a dyn crate::secure_key_store::SecureKeyStore,
    key: String,
}
impl<'a> InitialUpload<'a> {
    fn new(
        store: &'a dyn crate::secure_key_store::SecureKeyStore,
        authority: &arkret_sdk::AccountId,
        device: &str,
    ) -> Result<Self> {
        let scope = crate::secure_key_store::UserLocalStore::new(
            authority.clone(),
            arkret_sdk::DeviceId::new(device.to_owned())?,
        )?;
        Ok(Self {
            store,
            key: scope.secret_key("key_backup.initial_upload.v1"),
        })
    }
    async fn freeze(&self, body: &arkret_sdk::KeyBackup, event: &arkret_sdk::Event) -> Result<()> {
        let raw = serde_json::to_vec(&(body, event))?;
        anyhow::ensure!(
            self.store
                .compare_exchange_secret_bytes_durable(&self.key, None, &raw)
                .await?,
            "Another first backup is already pending"
        );
        Ok(())
    }
    async fn resume(
        &self,
        api: &crate::transport::TransportClient,
        authority: &arkret_sdk::AccountId,
        control: &arkret_sdk::RealmId,
        device: &str,
        method: arkret_sdk::KeyBackupRecipientMethod,
    ) -> Result<Option<String>> {
        let Some(raw) = self.store.read_secret_bytes_durable(&self.key).await? else {
            return Ok(None);
        };
        let (body, pointer): (arkret_sdk::KeyBackup, arkret_sdk::Event) =
            serde_json::from_slice(raw.as_slice())?;
        anyhow::ensure!(
            body.encryption.recipient_method == method
                && body.actor_id.as_account_id() == Some(authority)
                && body
                    .signature_proof
                    .device_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == device)
                && pointer.scope_ref.realm_id() == Some(control)
                && pointer.actor_id == body.actor_id,
            "Pending backup belongs to a different device, account, PCR or recovery method"
        );
        let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
        anyhow::ensure!(
            fence.belongs_to_account(authority) && fence.signer.device_id() == Some(device),
            "Pending backup session changed"
        );
        let accepted = api
            .put_key_backup(body.backup_id.as_str(), body.clone(), Some(pointer))
            .await?;
        fence.check()?;
        remember_uploaded_link(self.store, authority, device, &body, &accepted).await?;
        let basis =
            super::current_basis::ConfirmedBackupBasis::read(api, authority, control, device, None)
                .await?;
        anyhow::ensure!(
            basis.state()?.secret_storage.series_id() == Some(&body.series_id),
            "Initial backup series is no longer active"
        );
        crate::mls::runtime::mark_account_mls_secret_verified(self.store, authority)
            .await
            .map_err(|err| anyhow!("mark retried account MLS secret verified: {err}"))?;
        basis.check()?;
        self.store.delete_secret_durable(&self.key).await?;
        Ok(Some(body.backup_id.to_string()))
    }
}

/// Wrap the local account MLS secret behind a freshly-derived recovery KEK and
/// upload it to coland's `secret_storage` endpoint.
///
/// This is the upload half of the backup-prompt flow (the inverse of
/// [`crate::mls::account_recovery::auto_restore_mls_account_secret_with_passphrase`]).
/// It re-uses any prior account-secret backup's `backup_id`/series so the upload
/// stays in the same rotation series. Returns the `backup_id` it wrote.
pub async fn upload_mls_account_secret_backup_with_passphrase(
    api: &crate::transport::TransportClient,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    control_realm: &arkret_sdk::RealmId,
    actor_id: &str,
    device_id: &str,
    passphrase: &[u8],
) -> Result<String> {
    if passphrase_is_blank(passphrase) {
        return Err(anyhow!(
            "recovery passphrase is required to back up the account MLS secret"
        ));
    }

    crate::mls::runtime::load_account_mls_secret(secure_store, authority)
        .map_err(|err| anyhow!("load account MLS secret: {err}"))?
        .ok_or_else(|| anyhow!("no local account MLS secret to back up"))?;

    let initial_upload = InitialUpload::new(secure_store, authority, device_id)?;
    if let Some(id) = initial_upload
        .resume(
            api,
            authority,
            control_realm,
            device_id,
            arkret_sdk::KeyBackupRecipientMethod::PassphraseKdf,
        )
        .await?
    {
        return Ok(id);
    }
    let cleanup = SeriesCleanup::new(secure_store, authority, device_id)?;
    let (list_payload, expected_pointer, replacing) = cleanup
        .prepare_upload(api, authority, control_realm, actor_id, device_id)
        .await?;
    let previous_account_backup = if replacing {
        None
    } else {
        fetch_active_series_tail(
            secure_store,
            api,
            &list_payload,
            actor_id,
            device_id,
            BackupKind::SecretStorage,
        )
        .await?
    };
    let creates_initial_series = !replacing && previous_account_backup.is_none();
    // Fresh backup_id per immutable series link.
    let account_backup_id = fresh_backup_id().map_err(anyhow::Error::from)?;

    let kek = derive_vault_kek(passphrase).map_err(|err| anyhow!("derive KEK: {err}"))?;
    let basis = super::current_basis::ConfirmedBackupBasis::read(
        api,
        authority,
        control_realm,
        device_id,
        Some(&expected_pointer),
    )
    .await?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active device signer is required"))?;
    let auth = api
        .key_backup_authorization_binding(authority, &signer)
        .await?;
    basis.check_auth(&auth)?;
    let sign = |bytes: &[u8]| {
        signer.sign_raw(bytes).map_err(|error| {
            arkret_crypto::KeyBackupError::InvalidInput(format!(
                "device key backup signature: {error}"
            ))
        })
    };
    let predecessor = previous_account_backup
        .as_ref()
        .map(typed_backup_predecessor)
        .transpose()?;
    let secrets = crate::account_data::account_secret_generations_for_backup(
        &api.sdk_http_client()?,
        secure_store,
        authority,
    )
    .await?;
    let namespaces = crate::account_data::account_data_namespace_keys(secure_store, authority)?;
    crate::account_data::store_account_data_namespace_keys(secure_store, authority, &namespaces)
        .await?;
    let account_body = super::backup_body::build_account_secret_keybag(
        account_backup_id.as_str(),
        authority,
        device_id,
        &kek,
        &secrets,
        &namespaces,
        predecessor.as_ref(),
        &auth,
        &sign,
        Some(basis.source_commit_ref()?),
    )?;
    let pointer = if creates_initial_series {
        let intent = super::device_revoke::build_active_series_event(
            control_realm,
            actor_id,
            authority,
            BackupKind::SecretStorage,
            account_body.series_id.as_str(),
            &basis.state()?.secret_storage,
            &basis.state()?.authority_commit_id,
            basis.trust_anchor()?,
        )?
        .into_intent();
        let signed = api
            .event_submitter()?
            .author_independent_events(vec![intent])
            .await?;
        Some(
            signed
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("initial active series event was not signed"))?
                .into_event(),
        )
    } else {
        None
    };
    basis.check()?;
    if let Some(event) = &pointer {
        initial_upload.freeze(&account_body, event).await?;
        basis.check()?;
    }
    let accepted = api
        .put_key_backup(account_backup_id.as_str(), account_body.clone(), pointer)
        .await
        .map_err(|err| anyhow!("upload account MLS secret backup: {err}"))?;
    basis.check()?;
    remember_uploaded_link(secure_store, authority, device_id, &account_body, &accepted).await?;
    if replacing {
        cleanup
            .activate(api, &basis, &account_body, actor_id, device_id)
            .await?;
    }
    basis.check()?;
    crate::mls::runtime::mark_account_mls_secret_verified(secure_store, authority)
        .await
        .map_err(|err| anyhow!("mark uploaded account MLS secret verified: {err}"))?;

    if creates_initial_series {
        basis.check()?;
        secure_store
            .delete_secret_durable(&initial_upload.key)
            .await?;
    }
    Ok(account_backup_id.to_string())
}

/// Upload an HPKE `recovery_public_key` account-secret backup derived from the
/// user's 24-word Recovery Key.
pub async fn upload_mls_account_secret_backup_with_recovery_key(
    api: &crate::transport::TransportClient,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    control_realm: &arkret_sdk::RealmId,
    actor_id: &str,
    device_id: &str,
    recovery_key: &str,
) -> Result<String> {
    let recovery_public_key =
        crate::hpke_backup::derive_recovery_public_key_from_recovery_key(recovery_key)
            .map_err(|err| anyhow!("derive recovery HPKE public key: {err}"))?;
    crate::runtime_helpers::boxed_future(|| {
        upload_mls_account_secret_backup_with_recovery_public_key(
            api,
            secure_store,
            authority,
            control_realm,
            actor_id,
            device_id,
            &recovery_public_key,
        )
    })
    .await
}

/// Upload an HPKE `recovery_public_key` account-secret backup using the
/// already-known public recovery key. This path is used after the user has
/// confirmed the 24-word Recovery Key once; future automatic backups only need
/// the public recipient key and must not ask for the words again.
pub async fn upload_mls_account_secret_backup_with_recovery_public_key(
    api: &crate::transport::TransportClient,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    control_realm: &arkret_sdk::RealmId,
    actor_id: &str,
    device_id: &str,
    recovery_public_key: &[u8],
) -> Result<String> {
    if crate::mls_api_helpers::principal_core_id(actor_id)? != authority.principal_id {
        return Err(anyhow!("backup signer does not match the supplied account"));
    }
    if recovery_public_key.is_empty() {
        return Err(anyhow!("recovery public key is required"));
    }
    crate::mls::runtime::load_account_mls_secret(secure_store, authority)
        .map_err(|err| anyhow!("load account MLS secret: {err}"))?
        .ok_or_else(|| anyhow!("no local account MLS secret to back up"))?;

    let initial_upload = InitialUpload::new(secure_store, authority, device_id)?;
    if let Some(id) = initial_upload
        .resume(
            api,
            authority,
            control_realm,
            device_id,
            arkret_sdk::KeyBackupRecipientMethod::RecoveryPublicKey,
        )
        .await?
    {
        return Ok(id);
    }
    let cleanup = SeriesCleanup::new(secure_store, authority, device_id)?;
    let (list_payload, expected_pointer, replacing) = cleanup
        .prepare_upload(api, authority, control_realm, actor_id, device_id)
        .await?;
    let previous_account_backup = if replacing {
        None
    } else {
        fetch_active_series_tail(
            secure_store,
            api,
            &list_payload,
            actor_id,
            device_id,
            BackupKind::SecretStorage,
        )
        .await?
    };
    let creates_initial_series = !replacing && previous_account_backup.is_none();

    // SEC-05: stamp the actor's currently-accepted recovery policy into the
    // backup's `recovery_policy_ref` so a fresh-device restore can verify it
    // against the live policy and reject an old-policy / non-frontier replay.
    let active_policy = crate::recovery_flow::fetch_active_recovery_policy(api)
        .await
        .map_err(|err| anyhow!("fetch active recovery policy for backup binding: {err}"))?;
    let active_policy = active_policy
        .as_ref()
        .ok_or_else(|| anyhow!("active recovery policy is required for account-secret backup"))?;
    let (recovery_key_ref, recovery_policy_id, recovery_policy_version) =
        active_recovery_backup_recipient(active_policy, authority, actor_id, recovery_public_key)?;
    let recovery_policy_ref = (recovery_policy_id.as_str(), recovery_policy_version);

    let account_backup_id = fresh_backup_id().map_err(anyhow::Error::from)?;
    let basis = super::current_basis::ConfirmedBackupBasis::read(
        api,
        authority,
        control_realm,
        device_id,
        Some(&expected_pointer),
    )
    .await?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow!("active device signer is required"))?;
    let auth = api
        .key_backup_authorization_binding(authority, &signer)
        .await?;
    basis.check_auth(&auth)?;
    let sign = |bytes: &[u8]| {
        signer.sign_raw(bytes).map_err(|error| {
            arkret_crypto::KeyBackupError::InvalidInput(format!(
                "device key backup signature: {error}"
            ))
        })
    };
    let source_commit_ref = Some(basis.source_commit_ref()?);
    let secrets = crate::account_data::account_secret_generations_for_backup(
        &api.sdk_http_client()?,
        secure_store,
        authority,
    )
    .await?;
    let namespaces = crate::account_data::account_data_namespace_keys(secure_store, authority)?;
    crate::account_data::store_account_data_namespace_keys(secure_store, authority, &namespaces)
        .await?;
    let account_body =
        crate::key_backup::build_recovery_public_key_backup_body_for_items_in_series(
            account_backup_id.as_str(),
            &arkret_sdk::ActorId::account(authority.clone()),
            device_id,
            recovery_public_key,
            &recovery_key_ref,
            crate::key_backup::BackupKind::SecretStorage,
            super::backup_body::account_secret_items(&secrets, &namespaces)?,
            recovery_policy_ref,
            None,
            previous_account_backup.as_ref(),
            &auth,
            &sign,
            source_commit_ref,
        )?;
    let pointer = if creates_initial_series {
        let intent = super::device_revoke::build_active_series_event(
            control_realm,
            actor_id,
            authority,
            BackupKind::SecretStorage,
            account_body.series_id.as_str(),
            &basis.state()?.secret_storage,
            &basis.state()?.authority_commit_id,
            basis.trust_anchor()?,
        )?
        .into_intent();
        let signed = api
            .event_submitter()?
            .author_independent_events(vec![intent])
            .await?;
        Some(
            signed
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("initial active series event was not signed"))?
                .into_event(),
        )
    } else {
        None
    };
    basis.check()?;
    if let Some(event) = &pointer {
        initial_upload.freeze(&account_body, event).await?;
        basis.check()?;
    }
    let accepted = api
        .put_key_backup(account_backup_id.as_str(), account_body.clone(), pointer)
        .await
        .map_err(|err| anyhow!("upload recovery-key account MLS secret backup: {err}"))?;
    basis.check()?;
    remember_uploaded_link(secure_store, authority, device_id, &account_body, &accepted).await?;
    if replacing {
        cleanup
            .activate(api, &basis, &account_body, actor_id, device_id)
            .await?;
    }
    basis.check()?;
    crate::mls::runtime::mark_account_mls_secret_verified(secure_store, authority)
        .await
        .map_err(|err| anyhow!("mark uploaded account MLS secret verified: {err}"))?;

    if creates_initial_series {
        basis.check()?;
        secure_store
            .delete_secret_durable(&initial_upload.key)
            .await?;
    }
    Ok(account_backup_id.to_string())
}

#[cfg(test)]
mod tests;
