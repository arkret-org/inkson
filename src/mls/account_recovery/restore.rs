//! Import the account checkpoint secret without claiming content recovery.

use anyhow::{Context, Result, anyhow};
use garth::mls::backup_series::verify_series_chain;
use serde_json::{Value, json};

use super::backup_body::{decrypt_account_secret_keybag, open_account_secret_keybag};
use crate::mls::runtime::{
    active_secret_storage_series_id_for, all_secret_storage_backups,
    select_mls_account_secret_backup, select_mls_account_secret_backup_for_recipient,
    select_preferred_mls_account_secret_backup,
};

/// Offer recovery when the active series has a recoverable metadata candidate
/// and this device lacks a verified account secret. Discovery does not claim
/// that the candidate contains MLS material; unlocking its complete body and
/// validating the item, Account, policy and chain remain mandatory.
pub fn mls_restore_prompt_required(
    list_payload: &Value,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    device_id: &str,
) -> bool {
    let Some(candidate) = crate::mls::runtime::select_recovery_backup_candidate(list_payload)
    else {
        tracing::debug!(
            target: "recovery_diag",
            actor_id,
            device_id,
            required = false,
            reason = "no_recovery_backup_candidate",
            "MLS restore prompt decision"
        );
        return false;
    };
    if candidate.actor_id != arkret_sdk::ActorId::account(authority.clone()) {
        return false;
    }
    let account_secret_present =
        crate::mls::runtime::load_account_mls_secret(secure_store, authority)
            .ok()
            .flatten()
            .is_some();
    let account_secret_verified =
        crate::mls::runtime::account_mls_secret_verified(secure_store, authority).unwrap_or(false);
    let required = !account_secret_present || !account_secret_verified;
    tracing::debug!(
        target: "recovery_diag",
        actor_id,
        device_id,
        account_secret_present,
        account_secret_verified,
        required,
        reason = if !account_secret_present {
            "local_account_secret_missing"
        } else if !account_secret_verified {
            "local_account_secret_unverified"
        } else {
            "account_secret_ready"
        },
        "MLS restore prompt decision"
    );
    required
}

/// A metadata candidate can contain only account state, before the first MLS
/// write. An admitted local device may distinguish that case after fetching
/// the complete active series with unlock proof. Incomplete or changing cuts
/// retain the metadata decision; a local secret never proves absence by itself.
pub(crate) fn mls_restore_prompt_required_after_material(
    metadata: &Value,
    material: Option<&Value>,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    device_id: &str,
) -> bool {
    let required =
        mls_restore_prompt_required(metadata, secure_store, authority, actor_id, device_id);
    if !required {
        return false;
    }
    let Some(material) = material else {
        return true;
    };
    let Ok(list) = serde_json::from_value::<arkret_sdk::KeysBackupsPage>(metadata.clone()) else {
        return true;
    };
    let bodies = material
        .get("backups")
        .cloned()
        .and_then(|value| serde_json::from_value::<Vec<arkret_sdk::KeyBackup>>(value).ok());
    let Some(bodies) = bodies else {
        return true;
    };
    if list.has_more
        || list.next_cursor.is_some()
        || material.get("active_series") != metadata.get("active_series")
        || material.get("has_more") == Some(&Value::Bool(true))
        || material
            .get("next_cursor")
            .is_some_and(|cursor| !cursor.is_null())
        || bodies.len() != list.backups.len()
        || list.backups.iter().any(|summary| {
            bodies
                .iter()
                .filter(|body| crate::key_backup::backup_matches_summary(body, summary))
                .count()
                != 1
        })
        || bodies.iter().any(|body| {
            list.backups
                .iter()
                .filter(|summary| crate::key_backup::backup_matches_summary(body, summary))
                .count()
                != 1
        })
        || validate_backup_account(material, authority, actor_id).is_err()
        || verify_active_backup_series(material, "secret_storage").is_err()
    {
        return true;
    }
    let contains_mls_secret = bodies.iter().any(|body| {
        body.contents
            .iter()
            .any(|item| item.item_kind == arkret_sdk::SecretStorageItemKind::MlsAccountSecret)
    });
    tracing::debug!(
        contains_mls_secret,
        "complete active recovery material classified"
    );
    contains_mls_secret
}

/// Counts returned by [`auto_restore_mls_account_secret_with_passphrase`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountSecretRestoreReport {
    /// Whether the account MLS secret was imported or refreshed from the
    /// server backup on this call.
    pub account_secret_imported: bool,
}

pub(super) fn verify_active_backup_series(list_payload: &Value, backup_kind: &str) -> Result<()> {
    let class = arkret_sdk::BackupKind::try_from(backup_kind).map_err(|error| anyhow!(error))?;
    let Some(active_series) = active_secret_storage_series_id_for(list_payload, class) else {
        return Err(anyhow!(
            "{backup_kind} active-series pointer is unavailable"
        ));
    };
    let chain = crate::mls::runtime::iter_backup_bodies(list_payload)
        .filter(|body| {
            body.get("series_id").and_then(Value::as_str) == Some(active_series.as_str())
        })
        .cloned()
        .map(serde_json::from_value::<arkret_models_crypto::KeyBackup>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if chain.iter().any(|body| body.backup_kind != class) {
        return Err(anyhow!("unexpected class in active {backup_kind} series"));
    }
    let Some(tail) = chain.iter().max_by_key(|body| body.series_sequence) else {
        return Err(anyhow!(
            "authoritative {backup_kind} series has no envelopes"
        ));
    };
    verify_series_chain(tail, &chain).map_err(|error| anyhow!("{error}"))
}

pub(super) fn validate_backup_account(
    list_payload: &Value,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
) -> Result<()> {
    if crate::mls_api_helpers::principal_core_id(actor_id)? != authority.principal_id {
        return Err(anyhow!("backup restore principal binding mismatch"));
    }
    let current: arkret_sdk::BackupActiveSeriesState = serde_json::from_value(
        list_payload
            .get("active_series")
            .cloned()
            .ok_or_else(|| anyhow!("current backup pointers are unavailable"))?,
    )?;
    if current.account_id != *authority {
        return Err(anyhow!("active-series account binding mismatch"));
    }
    let expected_actor = arkret_sdk::ActorId::account(authority.clone());
    for body in crate::mls::runtime::iter_backup_bodies(list_payload) {
        if backup_actor(body)? != expected_actor {
            return Err(anyhow!("backup envelope actor binding mismatch"));
        }
    }
    Ok(())
}

fn backup_actor(body: &Value) -> Result<arkret_sdk::ActorId> {
    serde_json::from_value(
        body.get("actor_id")
            .cloned()
            .ok_or_else(|| anyhow!("backup record omits actor_id"))?,
    )
    .map_err(|error| anyhow!("invalid backup actor_id: {error}"))
}

/// Fetch bounded Account metadata pages for independent content-root deposits
/// and the Station's authoritative active secret-storage series, skipping
/// retained superseded secret-storage series via server-side filter pushdown.
/// Never return an interrupted or changing listing as a complete restore.
pub async fn fetch_mls_restore_payload(
    api: &crate::transport::TransportClient,
    actor_id: &str,
) -> Result<Value> {
    use arkret_sdk::{BackupKind, KeyBackupsListQuery};

    let expected_principal = crate::mls_api_helpers::principal_core_id(actor_id)?;
    let mut current: Option<arkret_sdk::BackupActiveSeriesState> = None;
    let mut backups = Vec::new();
    let mut bytes = 0usize;
    let mut count = 0usize;

    for kind in [
        BackupKind::ContentEpochRootDeposit,
        BackupKind::SecretStorage,
    ] {
        let series_id = match kind {
            BackupKind::ContentEpochRootDeposit => None,
            BackupKind::SecretStorage => {
                let state = current
                    .as_ref()
                    .expect("deposit listing establishes active_series state");
                let Some(id) = garth::mls::backup_selection::active_series_id(state) else {
                    continue;
                };
                Some(id.clone())
            }
        };
        let mut query = KeyBackupsListQuery {
            series_id: series_id.clone(),
            backup_kind: Some(kind),
            cursor: None,
            limit: Some(200),
        };
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let page = api.list_key_backups_page(&query).await?;
            match &current {
                None => {
                    if page.active_series.account_id.principal_id != expected_principal {
                        return Err(anyhow!("backup discovery account binding mismatch"));
                    }
                    current = Some(page.active_series.clone());
                }
                Some(expected) if &page.active_series != expected => {
                    return Err(anyhow!(
                        "backup state changed during recovery discovery; retry"
                    ));
                }
                Some(_) => {}
            }
            if page.has_more != page.next_cursor.is_some() {
                return Err(anyhow!("inconsistent backup listing continuation"));
            }
            bytes = bytes.saturating_add(serde_json::to_vec(&page)?.len());
            count = count.saturating_add(page.backups.len());
            if bytes > 8 * 1024 * 1024 || count > 4096 {
                return Err(anyhow!(
                    "backup inventory exceeds this device's recovery metadata budget"
                ));
            }
            for entry in page.backups {
                if entry.backup_kind != kind {
                    return Err(anyhow!(
                        "backup listing returned an entry outside the requested backup_kind"
                    ));
                }
                if let Some(expected_series) = &series_id
                    && &entry.series_id != expected_series
                {
                    return Err(anyhow!(
                        "backup listing returned an entry outside the requested active series"
                    ));
                }
                backups.push(entry);
            }
            let Some(cursor) = page.next_cursor else {
                break;
            };
            if !seen.insert(cursor.to_string()) {
                return Err(anyhow!("backup listing repeated its cursor"));
            }
            query.cursor = Some(cursor);
        }
    }
    let active_series = current.ok_or_else(|| anyhow!("backup discovery returned no pages"))?;
    Ok(serde_json::to_value(arkret_sdk::KeysBackupsPage {
        backups,
        active_series,
        next_cursor: None,
        has_more: false,
    })?)
}

/// An encrypted projection can arrive before its portable backup metadata.
/// Wait briefly for an active recoverable candidate. This metadata probe
/// never establishes the candidate's contents or decryptability.
pub async fn fetch_mls_restore_payload_after_encrypted_projection(
    api: &crate::transport::TransportClient,
    actor_id: &str,
) -> Result<Value> {
    let mut payload = fetch_mls_restore_payload(api, actor_id).await?;
    for _ in 0..5 {
        if crate::mls::runtime::select_recovery_backup_candidate(&payload).is_some() {
            break;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1)).await;
        payload = fetch_mls_restore_payload(api, actor_id).await?;
    }
    Ok(payload)
}

pub async fn fetch_mls_restore_payload_with_unlock_proof(
    api: &crate::transport::TransportClient,
    actor_id: &str,
    device_id: &str,
) -> Result<Value> {
    let payload = fetch_mls_restore_payload(api, actor_id).await?;
    hydrate_mls_restore_payload_with_unlock_proof(api, payload, actor_id, device_id).await
}

async fn hydrate_mls_restore_payload_with_unlock_proof(
    api: &crate::transport::TransportClient,
    payload: Value,
    actor_id: &str,
    device_id: &str,
) -> Result<Value> {
    let mut full_backups = Vec::new();
    for entry in payload
        .get("backups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let backup_id = entry
            .get("backup_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let class = if entry.get("ciphertext").is_some() {
            serde_json::from_value::<arkret_sdk::KeyBackup>(entry.clone())?.backup_kind
        } else {
            serde_json::from_value::<arkret_sdk::KeyBackupSummary>(entry.clone())?.backup_kind
        };
        if class == arkret_sdk::BackupKind::SecretStorage {
            let Some(series) = active_secret_storage_series_id_for(&payload, class) else {
                continue;
            };
            if entry.get("series_id").and_then(Value::as_str) != Some(series.as_str()) {
                continue;
            }
        }
        if entry.get("ciphertext").is_some() {
            full_backups.push(entry);
            continue;
        }
        let backup_id = if backup_id.is_empty() {
            "(unknown)"
        } else {
            backup_id.as_str()
        };
        let signer = crate::event_signer::active_signer();
        let full = crate::key_backup::fetch_key_backup_with_device_unlock_proof(
            api,
            &entry,
            actor_id,
            device_id,
            signer.as_ref(),
        )
        .await
        .with_context(|| format!("fetch key backup {backup_id} with unlock proof"))?;
        full_backups.push(full);
    }
    let full_payload = json!({
        "backups": full_backups,
        "active_series": payload.get("active_series").cloned().unwrap_or(Value::Null),
        "next_cursor": payload.get("next_cursor").cloned().unwrap_or(Value::Null),
        "has_more": false,
        "state": payload.get("state").cloned().unwrap_or_else(|| json!("active")),
    });
    Ok(full_payload)
}

/// Import the account checkpoint secret from a complete authenticated backup list.
/// This never installs MLS private state or marks historical content as recovered.
pub async fn restore_mls_account_secret_with_passphrase_from_payload(
    api: &crate::transport::TransportClient,
    list_payload: &Value,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    device_id: &str,
    passphrase: &[u8],
) -> Result<AccountSecretRestoreReport> {
    let mut report = AccountSecretRestoreReport::default();
    validate_backup_account(list_payload, authority, actor_id)?;

    // Refresh an incomplete bootstrap's checkpoint key when a backup exists.
    let has_local_secret = crate::mls::runtime::load_device_checkpoint_secret(
        secure_store,
        authority,
        &arkret_sdk::DeviceId::new(device_id.to_owned())
            .map_err(|error| anyhow!("invalid device id: {error}"))?,
    )
    .is_ok();
    if let Some(secret_body) = select_mls_account_secret_backup(list_payload) {
        // Fail closed against series rollback / withholding: the selected tail
        // must sit at the end of a complete, digest-linked chain back to genesis
        // before we trust it as the account secret to import.
        let tail: arkret_models_crypto::KeyBackup = serde_json::from_value(secret_body.clone())?;
        let chain = all_secret_storage_backups(list_payload)
            .into_iter()
            .map(serde_json::from_value::<arkret_models_crypto::KeyBackup>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        verify_series_chain(&tail, &chain).map_err(|error| anyhow!("{error}"))?;
        let trusted_key = accepted_backup_key(api, authority, list_payload, &tail).await?;
        let keybag = decrypt_account_secret_keybag(&trusted_key, passphrase, &secret_body)?;
        crate::mls::runtime::replace_account_mls_secret_versions(
            secure_store,
            authority,
            &keybag.secrets,
        )
        .await?;
        let namespace = match keybag.namespace_keys {
            Some(keys) => keys,
            None => {
                let first = &keybag.secrets[0].secret;
                zeroize::Zeroizing::new([
                    crate::account_data::account_data_namespace_key_from_secret(first)?,
                    crate::account_data::productivity_account_data_namespace_key(first)?,
                ])
            }
        };
        crate::account_data::store_account_data_namespace_keys(secure_store, authority, &namespace)
            .await?;
        crate::mls::runtime::mark_account_mls_secret_verified(secure_store, authority)
            .await
            .map_err(|err| anyhow!("mark restored account MLS secret verified: {err}"))?;
        report.account_secret_imported = true;
    } else if !has_local_secret {
        return Err(anyhow!(
            "no mls_account_secret backup on server; checkpoint secret cannot be imported"
        ));
    }
    Ok(report)
}

/// Open the policy-bound account checkpoint secret with the backup HPKE key.
/// Historical originals and fresh MLS membership require their own verification.
pub async fn restore_mls_account_secret_with_recovery_key_from_payload(
    api: &crate::transport::TransportClient,
    list_payload: &Value,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    recovery_private_key: &[u8],
    policy: &arkret_models_crypto::RecoveryPolicySummary,
) -> Result<AccountSecretRestoreReport> {
    let mut report = AccountSecretRestoreReport::default();
    validate_backup_account(list_payload, authority, actor_id)?;
    verify_active_backup_series(
        list_payload,
        crate::key_backup::BackupKind::SecretStorage.as_str(),
    )?;
    let public = arkret_crypto::hpke::x25519_public_key(recovery_private_key)?;
    let (recipient, policy_id, revision) =
        super::upload::active_recovery_backup_recipient(policy, authority, actor_id, &public)?;
    let secret_body = select_mls_account_secret_backup_for_recipient(list_payload, &recipient)
        .ok_or_else(|| anyhow!("no account-secret backup for this active recovery recipient"))?;
    let trusted_key = accepted_backup_key(
        api,
        authority,
        list_payload,
        &serde_json::from_value(secret_body.clone())?,
    )
    .await?;
    let keybag = open_account_secret_keybag(
        &trusted_key,
        recovery_private_key,
        &secret_body,
        (policy_id.as_str(), revision),
    )?;
    crate::mls::runtime::replace_account_mls_secret_versions(
        secure_store,
        authority,
        &keybag.secrets,
    )
    .await?;
    let namespace = match keybag.namespace_keys {
        Some(keys) => keys,
        None => {
            let first = &keybag.secrets[0].secret;
            zeroize::Zeroizing::new([
                crate::account_data::account_data_namespace_key_from_secret(first)?,
                crate::account_data::productivity_account_data_namespace_key(first)?,
            ])
        }
    };
    crate::account_data::store_account_data_namespace_keys(secure_store, authority, &namespace)
        .await?;
    crate::mls::runtime::mark_account_mls_secret_verified(secure_store, authority)
        .await
        .map_err(|err| anyhow!("mark restored account MLS secret verified: {err}"))?;
    report.account_secret_imported = true;

    Ok(report)
}

/// Fetch authenticated backup material and import only the checkpoint secret.
pub async fn auto_restore_mls_account_secret_with_passphrase(
    api: &crate::transport::TransportClient,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    device_id: &str,
    passphrase: &[u8],
) -> Result<AccountSecretRestoreReport> {
    // Fetch complete material before importing the account checkpoint key.
    let payload = fetch_mls_restore_payload_with_unlock_proof(api, actor_id, device_id).await?;
    restore_mls_account_secret_with_passphrase_from_payload(
        api,
        &payload,
        secure_store,
        authority,
        actor_id,
        device_id,
        passphrase,
    )
    .await
}

/// Decide whether the app should prompt the user to set a recovery passphrase
/// and back up their account MLS secret.
///
/// This is the mirror of [`mls_restore_prompt_required`]: it fires when the
/// user HAS used encryption (a local account MLS secret exists) but the server
/// holds NO `mls_account_secret` backup yet, so switching browsers would lose
/// their checkpoint key. Normal users never reach the explicit recovery-setup screen,
/// so without this nudge their account secret stays purely local.
///
/// Returns `false` when a server backup already exists (nothing to do), and
/// `false` when there is no local account secret (the user never used
/// encryption — don't nag).
pub fn mls_backup_prompt_required(
    list_payload: &Value,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
) -> bool {
    if select_preferred_mls_account_secret_backup(list_payload).is_some() {
        return false;
    }
    matches!(
        crate::mls::runtime::load_account_mls_secret(secure_store, authority),
        Ok(Some(_))
    )
}

async fn accepted_backup_key(
    api: &crate::transport::TransportClient,
    authority: &arkret_sdk::AccountId,
    payload: &Value,
    backup: &arkret_sdk::KeyBackup,
) -> Result<ed25519_dalek::VerifyingKey> {
    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    let state = super::current_basis::state_from_payload(payload)?;
    super::current_basis::verify_envelope_source(
        &http,
        &source,
        authority,
        &state.control_realm_id,
        backup,
    )
    .await
}
