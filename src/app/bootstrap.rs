//! Pure functions and small data types for post-login / startup-check effects.
//!
//! mechanically moved from `app.rs`; move-only, with no changes to
//! logic, signatures, or canonical bytes.
//! This module groups three concerns:
//!   - session refresh feasibility checks (`has_bootstrap_refresh_material`, etc.);
//!   - device authorization state projections (`*_device_authorization_*`);
//!   - MLS backup/unlock dual checks and device-message Welcome bootstrap
//!     (`mls_recovery_setup_missing` / `mls_welcome_bootstrap_key` /
//!     `bootstrap_mls_welcome_for_realm`).
//!
//! `app.rs` re-exports with `pub(crate) use bootstrap::*;`, preserving existing
//! call sites and `app/tests.rs` `use super::*` resolution paths.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use garth::mls::backup_selection::recovery_setup_prompt_required;
use glory::Cage;
use serde_json::Value;

use super::server_key;
use crate::state::LocalStateStore;

pub(crate) const RECOVERY_AUTO_PROMPT_SHOWN_KEY: &str = "recovery.auto_prompt_shown.v1";
pub(crate) const RECOVERY_AUTO_PROMPT_LOCAL_ONLY_SHOWN_KEY: &str =
    "recovery.auto_prompt_local_only_shown.v1";

pub(crate) fn has_bootstrap_refresh_material(
    store: &LocalStateStore,
    active_account: Option<&crate::config::ActiveAccountContext>,
) -> bool {
    let Some(account) = active_account else {
        return false;
    };
    let state = store.load();
    state.session_grant.as_ref().is_some_and(|grant| {
        crate::identity::session_refresh::grant_matches_station(grant, account.server_url.as_str())
            && crate::identity::session_refresh::grant_matches_principal_id(
                grant,
                account.principal_id(),
            )
            && grant.device_id == account.device_id
            && grant.audience_id == account.authority.station_id
            && !crate::identity::session_refresh::grant_is_dead(grant)
    })
}

pub(crate) fn local_state_has_encrypted_realm(state_store: &LocalStateStore) -> bool {
    // A scope is encrypted exactly when its own `ak.mls.genesis` is accepted in
    // the cached typed current results; there is no create-locked
    // `encryption_profile` to read off the stored projection any more. The
    // judgement lives in one place, so ask the store per Realm rather than
    // re-deriving it from the projection JSON here.
    state_store
        .load()
        .realm_tree_projections
        .keys()
        .any(|realm_id| state_store.realm_projection_is_mls_encrypted(realm_id))
}

pub(crate) fn local_mls_epoch_floor_all(state_store: &LocalStateStore) -> u64 {
    // This is only a local change-detection key for recovery prompts and
    // Kanban refresh. A retired Seal mirror cannot supply an authoritative
    // MLS epoch; the persisted encrypted checkpoint is the local source.
    max_local_checkpoint_epoch(
        state_store
            .mls_local_checkpoints()
            .into_values()
            .map(|snapshot| snapshot.epoch),
    )
}

fn max_local_checkpoint_epoch(epochs: impl IntoIterator<Item = u64>) -> u64 {
    epochs.into_iter().max().unwrap_or(0)
}

pub(crate) fn recovery_setup_prompt_required_for_local_state(
    account_recovery_configured: Option<bool>,
    local_recovery_configured: bool,
) -> bool {
    recovery_setup_prompt_required(account_recovery_configured) && !local_recovery_configured
}

pub(crate) fn recovery_setup_prompt_required_for_account_state(
    account_recovery_configured: Option<bool>,
    local_recovery_configured: bool,
    account_has_other_active_devices: bool,
) -> bool {
    recovery_setup_prompt_required_for_local_state(
        account_recovery_configured,
        local_recovery_configured,
    ) && !account_has_other_active_devices
}

pub(crate) fn recovery_auto_prompt_pending_local_only_fingerprint(
    store: &LocalStateStore,
    account_recovery_configured: Option<bool>,
) -> Option<String> {
    if !matches!(account_recovery_configured, Some(false)) {
        return None;
    }
    let fingerprint = crate::views::recovery::local_recovery_key_fingerprint(store)?;
    let prompted_fingerprint = store
        .load_plain_local_data(RECOVERY_AUTO_PROMPT_LOCAL_ONLY_SHOWN_KEY)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if prompted_fingerprint.as_deref() == Some(fingerprint.as_str()) {
        return None;
    }
    Some(fingerprint)
}

pub(crate) fn recovery_auto_prompt_already_prompted(
    store: &LocalStateStore,
    account_recovery_configured: Option<bool>,
) -> bool {
    if recovery_auto_prompt_pending_local_only_fingerprint(store, account_recovery_configured)
        .is_some()
    {
        return false;
    }
    store
        .load_plain_local_data(RECOVERY_AUTO_PROMPT_SHOWN_KEY)
        .is_some()
}

/// Only a valid current checkpoint can authorize the exact device.
fn device_authorization_from_record(device: &Value) -> bool {
    serde_json::from_value::<arkret_sdk::AccountDeviceSummary>(device.clone())
        .ok()
        .is_some_and(|summary| {
            summary.status == arkret_sdk::DeviceSummaryStatus::Active
                && summary.verification_state
                    == arkret_sdk::DeviceSummaryVerificationState::Verified
                && summary.validate().is_ok()
        })
}

/// Whether the account has any `recovery_public_key` secret-storage backup at
/// all, in any series.
fn recovery_public_key_secret_storage_backup_present(list_payload: &Value) -> bool {
    crate::mls::runtime::iter_backup_bodies(list_payload)
        .any(crate::mls::runtime::is_recovery_public_key_account_secret_backup)
}

pub(crate) fn current_device_authorization_from_account_viewer(
    viewer: &Value,
    configured_device_id: &str,
) -> Option<bool> {
    let configured_device = configured_device_id.trim();
    let devices = viewer.get("devices").and_then(Value::as_array)?;
    if devices.is_empty() {
        return None;
    }

    let current_row = (!configured_device.is_empty()).then(|| {
        devices.iter().find(|device| {
            device
                .get("device_id")
                .and_then(Value::as_str)
                .map(str::trim)
                == Some(configured_device)
        })
    })?;

    match current_row {
        Some(device) => Some(device_authorization_from_record(device)),
        None => Some(false),
    }
}

pub(crate) fn account_has_other_active_devices_from_account_viewer(
    viewer: &Value,
    configured_device_id: &str,
) -> bool {
    let current_device = configured_device_id.trim();
    viewer
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|device| {
            device
                .get("device_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|device_id| !device_id.is_empty() && device_id != current_device)
                && device.get("status").and_then(Value::as_str) == Some("active")
        })
}

pub(crate) fn device_authorization_required_from_account_viewer(
    viewer: &Value,
    configured_device_id: &str,
) -> bool {
    !matches!(
        current_device_authorization_from_account_viewer(viewer, configured_device_id),
        Some(true)
    )
}

fn recovery_key_path_configured_for_mls_setup(
    list_payload: &Value,
    state_store: &LocalStateStore,
    account_recovery_configured: Option<bool>,
) -> bool {
    if matches!(account_recovery_configured, Some(true)) {
        return true;
    }
    if !recovery_public_key_secret_storage_backup_present(list_payload) {
        return false;
    }
    crate::views::recovery::local_recovery_key_fingerprint(state_store).is_some()
        || crate::views::recovery::local_recovery_public_key(state_store).is_some()
}

pub(crate) fn mls_recovery_setup_missing(
    list_payload: &Value,
    state_store: &LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    account_recovery_configured: Option<bool>,
) -> bool {
    if crate::mls::account_recovery::select_preferred_mls_account_secret_backup(list_payload)
        .is_some()
        || crate::mls::account_recovery::select_mls_account_secret_backup(list_payload).is_some()
    {
        return false;
    }
    if matches!(
        crate::mls::runtime::load_account_mls_secret(secure_store, authority),
        Ok(Some(_))
    ) {
        return false;
    }
    if recovery_key_path_configured_for_mls_setup(
        list_payload,
        state_store,
        account_recovery_configured,
    ) {
        return false;
    }
    local_state_has_encrypted_realm(state_store)
}

pub(crate) fn mls_welcome_bootstrap_key(
    server_url: &url::Url,
    session_credential: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    realm_id: &arkret_sdk::RealmId,
    e2ee_ready: bool,
    sync_bootstrap_complete: bool,
) -> Option<String> {
    if !e2ee_ready || !sync_bootstrap_complete {
        return None;
    }
    let base = server_key(server_url.as_str());
    let session = session_credential.trim();
    let principal = authority.principal_id.as_str();
    let station = authority.station_id.as_str();
    let device = device_id.as_str();
    let realm = realm_id.as_str();
    if base.is_empty()
        || session.is_empty()
        || principal.is_empty()
        || station.is_empty()
        || device.is_empty()
        || realm.is_empty()
    {
        return None;
    }

    let mut token_hash = DefaultHasher::new();
    session.hash(&mut token_hash);
    Some(format!(
        "{base}|{principal}|{station}|{device}|{realm}|{:016x}",
        token_hash.finish()
    ))
}

pub(crate) fn mls_key_package_publish_key(
    server_url: &url::Url,
    session_credential: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    e2ee_ready: bool,
    sync_bootstrap_complete: bool,
) -> Option<String> {
    if !e2ee_ready || !sync_bootstrap_complete {
        return None;
    }
    let base = server_key(server_url.as_str());
    let session = session_credential.trim();
    let principal = authority.principal_id.as_str();
    let station = authority.station_id.as_str();
    let device = device_id.as_str();
    if base.is_empty()
        || session.is_empty()
        || principal.is_empty()
        || station.is_empty()
        || device.is_empty()
    {
        return None;
    }

    let mut token_hash = DefaultHasher::new();
    session.hash(&mut token_hash);
    Some(format!(
        "{base}|{principal}|{station}|{device}|{:016x}",
        token_hash.finish()
    ))
}

pub(crate) fn local_mls_key_package_publish_hint(
    base_url: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> String {
    let base_scope = server_key(base_url);
    if base_scope.is_empty() {
        return "not-ready".to_owned();
    }
    local_mls_key_material_hint(authority, device_id)
        .unwrap_or_else(|error| format!("error:{error}"))
}

pub(crate) fn local_mls_key_material_hint(
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<String, String> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let inventory = crate::mls::runtime::load_mls_key_package_inventory(
        secure_store.as_ref(),
        authority,
        device_id,
    )
    .map_err(|error| error.to_string())?;
    let mut available = Vec::new();
    for entry in inventory.entries.values() {
        if crate::mls::runtime::load_mls_key_package_identity_state(
            secure_store.as_ref(),
            authority,
            device_id,
            entry.keypackage_ref.as_str(),
        )
        .map_err(|error| error.to_string())?
        .is_some()
        {
            available.push(entry.keypackage_id.as_str());
        }
    }
    available.sort_unstable();
    arkret_sdk::canonical::canonical_sha256(&available).map_err(|error| error.to_string())
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum KeyPackageMaintenanceError {
    #[error("MLS KeyPackage maintenance is held by another runtime; retry")]
    Busy,
    #[error("{0}")]
    Failed(String),
}

pub(crate) async fn ensure_local_mls_key_package_inventory(
    base_url: String,
    session_credential: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
) -> Result<Option<String>, KeyPackageMaintenanceError> {
    let base_scope = server_key(&base_url);
    if base_scope.is_empty() || session_credential.trim().is_empty() {
        return Ok(None);
    }
    Ok(
        maintain_local_mls_key_packages(&base_url, &session_credential, &authority, &device_id)
            .await?
            .latest_key_package_id,
    )
}

pub(crate) async fn manual_refill_local_mls_key_packages(
    base_url: String,
    session_credential: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
) -> Result<usize, String> {
    let base_scope = server_key(&base_url);
    if base_scope.is_empty() || session_credential.trim().is_empty() {
        return Ok(0);
    }
    Ok(
        maintain_local_mls_key_packages(&base_url, &session_credential, &authority, &device_id)
            .await
            .map_err(|error| error.to_string())?
            .published_count,
    )
}

struct LocalMlsKeyPackageMaintenanceOutcome {
    latest_key_package_id: Option<String>,
    published_count: usize,
}

const KEYPACKAGE_MIN_AVAILABLE: usize = 8;

async fn maintain_local_mls_key_packages(
    base_url: &str,
    session_credential: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<LocalMlsKeyPackageMaintenanceOutcome, KeyPackageMaintenanceError> {
    let Some(lease) = crate::keypackage_maintenance::acquire(base_url, authority, device_id)
        .await
        .map_err(|error| {
            KeyPackageMaintenanceError::Failed(format!(
                "acquire MLS KeyPackage maintenance lease: {error}"
            ))
        })?
    else {
        return Err(KeyPackageMaintenanceError::Busy);
    };
    let outcome = run_local_mls_key_package_maintenance_cycle(
        base_url,
        session_credential,
        authority,
        device_id,
    )
    .await;
    let release = lease
        .release()
        .await
        .map_err(|error| format!("release MLS KeyPackage maintenance lease: {error}"));
    match (outcome, release) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(error), _) | (Ok(_), Err(error)) => Err(KeyPackageMaintenanceError::Failed(error)),
    }
}

async fn run_local_mls_key_package_maintenance_cycle(
    base_url: &str,
    session_credential: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<LocalMlsKeyPackageMaintenanceOutcome, String> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let epoch = crate::identity::device_directory::cache_epoch();
    let directory = crate::transport::auth::with_authed_sdk_client(
        base_url,
        session_credential.to_owned(),
        |http| async move {
            crate::transport::keys::query_keys(&http, authority, device_id.as_str()).await
        },
    )
    .await
    .map_err(|error| error.display())?;
    crate::identity::device_directory::cache_accepted_device_evidence_from_outcome(
        epoch,
        &directory,
        authority,
        device_id.as_str(),
    )
    .ok_or_else(|| "MLS device authorization unavailable or superseded".to_string())?;
    let mut inventory = crate::mls::runtime::load_mls_key_package_inventory(
        secure_store.as_ref(),
        authority,
        device_id,
    )
    .map_err(|error| format!("load local MLS KeyPackage inventory: {error}"))?;

    let now = crate::clock::now_utc();
    let mut revoke_refs = Vec::new();
    for entry in inventory.entries.values_mut() {
        use crate::mls::runtime::KeyPackageMaterial;
        if entry.state == arkret_sdk::MlsKeyPackageState::Retired && !entry.has_private_state {
            continue;
        }
        let material = crate::mls::runtime::key_package_material(
            secure_store.as_ref(),
            authority,
            device_id,
            entry.keypackage_ref.as_str(),
        )
        .await
        .map_err(|error| format!("load MLS KeyPackage private state: {error}"))?;
        let present = material == KeyPackageMaterial::Available;
        entry.has_private_state = present;
        if material == KeyPackageMaterial::Missing
            && entry.expires_at > now
            && entry.state == arkret_sdk::MlsKeyPackageState::Published
        {
            revoke_refs.push(entry.keypackage_ref.to_string());
        }
        if entry.state == arkret_sdk::MlsKeyPackageState::Published
            && (!present || entry.expires_at <= now)
        {
            // Expiry closes the replenishment slot. A timely winning Add can still arrive.
            entry.state = arkret_sdk::MlsKeyPackageState::Retired;
        }
    }
    revoke_refs.sort();
    revoke_refs.dedup();
    if !revoke_refs.is_empty() {
        let revoke_device_id = device_id.clone();
        let outcome = crate::transport::auth::with_endpoint_clients(
            base_url,
            session_credential.to_owned(),
            None,
            |clients| async move {
                clients
                    .mls()
                    .revoke_key_packages(&revoke_device_id, revoke_refs)
                    .await
            },
        )
        .await
        .map_err(|error| format!("revoke stale MLS KeyPackages: {}", error.display()))?;
        let retryable_failures = outcome
            .failures
            .iter()
            .filter(|failure| {
                !matches!(
                    failure.reason_code.as_str(),
                    "already_consumed" | "already_consumed_or_missing" | "not_found"
                )
            })
            .map(|failure| failure.reason_code.as_str())
            .collect::<Vec<_>>();
        if !retryable_failures.is_empty() {
            return Err(format!(
                "revoke stale MLS KeyPackages returned retryable failures: {}",
                retryable_failures.join(",")
            ));
        }
        if !outcome.failures.is_empty() {
            tracing::warn!(
                failure_count = outcome.failures.len(),
                "some stale MLS KeyPackages were already terminal"
            );
        }
    }

    crate::mls::runtime::store_mls_key_package_inventory(
        secure_store.as_ref(),
        authority,
        device_id,
        &inventory,
    )
    .map_err(|error| format!("store MLS KeyPackage availability: {error}"))?;

    // Both background and explicit maintenance publish only the observed
    // local deficit. Unobserved remote claims do not authorize overfill.
    let deficit = inventory.maintenance_deficit(now, KEYPACKAGE_MIN_AVAILABLE);
    let (published, frozen) = {
        publish_fresh_local_mls_key_package_batch(
            base_url,
            session_credential,
            authority,
            device_id,
            secure_store.as_ref(),
            deficit,
        )
        .await?
    };
    let count = published
        .iter()
        .filter(|entry| entry.state == arkret_sdk::MlsKeyPackageState::Published)
        .count();
    for entry in published {
        inventory
            .entries
            .entry(entry.keypackage_id.clone())
            .or_insert(entry);
    }
    crate::mls::runtime::store_mls_key_package_inventory(
        secure_store.as_ref(),
        authority,
        device_id,
        &inventory,
    )
    .map_err(|error| format!("store MLS KeyPackage inventory: {error}"))?;
    if let Some((key, original)) = frozen {
        let inventory_key =
            crate::mls::runtime::mls_key_package_inventory_key(authority, device_id)
                .map_err(|e| e.to_string())?;
        secure_store
            .store_secret_durable(
                &inventory_key,
                &serde_json::to_string(&inventory).map_err(|e| e.to_string())?,
            )
            .await
            .map_err(|e| e.to_string())?;
        if !secure_store
            .compare_exchange_secret_bytes_durable(&key, Some(&original), b"null")
            .await
            .map_err(|e| e.to_string())?
        {
            return Err("KeyPackage upload changed before settlement".into());
        }
    }
    for entry in inventory
        .entries
        .values()
        .filter(|entry| entry.has_private_state && entry.expires_at <= now)
    {
        let Some(owner) = &entry.publication_owner else {
            continue;
        };
        if owner.actor_id != arkret_sdk::ActorId::account(authority.clone())
            || owner.endpoint
                != (arkret_wire::EndpointId::Device {
                    device_id: device_id.clone(),
                })
        {
            continue;
        }
        let reference = entry.keypackage_ref.clone();
        let verified = crate::transport::auth::with_endpoint_clients(
            base_url,
            session_credential.to_owned(),
            None,
            |clients| async move { clients.mls().verified_keypackage_disposal(&reference).await },
        )
        .await;
        match verified {
            Ok(true) => crate::mls::runtime::retire_installed_key_package(
                secure_store.as_ref(),
                authority,
                device_id,
                entry.keypackage_ref.as_str(),
            )
            .await
            .map_err(|error| format!("discard terminal MLS init private key: {error}"))?,
            Ok(false) => {}
            Err(error) => {
                tracing::debug!(reason = %error.display(), "retained MLS init private key pending verified disposal")
            }
        }
    }
    Ok(LocalMlsKeyPackageMaintenanceOutcome {
        latest_key_package_id: inventory
            .entries
            .values()
            .next_back()
            .map(|entry| entry.keypackage_id.clone()),
        published_count: count,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingUpload {
    started_at: arkret_canonical::Timestamp,
    owner: arkret_wire::MlsJoinSigner,
    body: arkret_models_crypto::KeyPackagesUploadRequestBody,
    records: Vec<arkret_sdk::MlsKeyPackageRecord>,
}

type UploadJournal = Option<(String, Vec<u8>)>;

async fn publish_fresh_local_mls_key_package_batch(
    base_url: &str,
    session_credential: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    count: usize,
) -> Result<
    (
        Vec<arkret_sdk::LocalMlsKeyPackageInventoryEntry>,
        UploadJournal,
    ),
    String,
> {
    let key = crate::secure_key_store::UserLocalStore::new(authority.clone(), device_id.clone())
        .map_err(|e| e.to_string())?
        .secret_key("mls.keypackage.upload.v1");
    let old = secure_store
        .read_secret_bytes_durable(&key)
        .await
        .map_err(|e| e.to_string())?;
    let pending = old
        .as_ref()
        .map(|bytes| serde_json::from_slice::<Option<PendingUpload>>(bytes.as_slice()))
        .transpose()
        .map_err(|e| e.to_string())?
        .flatten();
    let (pending, original) = if let Some(pending) = pending {
        let bytes = old
            .as_ref()
            .expect("decoded pending batch")
            .as_slice()
            .to_vec();
        (pending, bytes)
    } else {
        if count == 0 {
            return Ok((vec![], None));
        }
        let mut records = Vec::with_capacity(count);
        #[cfg(target_arch = "wasm32")]
        let mut private_keys =
            zeroize::Zeroizing::new(Vec::<(String, Option<Vec<u8>>)>::with_capacity(count));
        for _ in 0..count {
            let identity =
                crate::mls_api_helpers::ordinary_mls_identity(authority.clone(), device_id.clone())
                    .map_err(|error| format!("create MLS identity: {error}"))?;
            let record = identity
                .key_package_record()
                .map_err(|error| format!("create MLS KeyPackage: {error}"))?;
            let keypackage_ref = record.keypackage_ref.as_str().to_owned();
            let private_state = identity
                .export_private_state()
                .map_err(|error| format!("export MLS KeyPackage identity state: {error}"))?;
            // Fresh keys are exclusively owned by this unpublished batch.
            // IndexedDB commits them together with the upload journal.
            #[cfg(target_arch = "wasm32")]
            {
                use base64::Engine as _;
                if private_state.is_empty() {
                    return Err("empty MLS KeyPackage private state".into());
                }
                let slot = crate::mls::runtime::mls_key_package_identity_state_key(
                    authority,
                    device_id,
                    &keypackage_ref,
                )
                .map_err(|error| error.to_string())?;
                let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&private_state)
                    .into_bytes();
                private_keys.push((slot, Some(bytes)));
            }
            #[cfg(not(target_arch = "wasm32"))]
            crate::mls::runtime::store_mls_key_package_identity_state_durable(
                secure_store,
                authority,
                device_id,
                &keypackage_ref,
                &private_state,
            )
            .await
            .map_err(|error| format!("store MLS KeyPackage private state: {error}"))?;
            records.push(record);
        }
        let publish_device_id = device_id.to_string();
        let publish_records = records.clone();
        let (body, owner) = crate::transport::auth::with_endpoint_clients(
            base_url,
            session_credential.to_owned(),
            None,
            |clients| async move {
                clients
                    .mls()
                    .prepare_key_packages(&publish_device_id, &publish_records)
                    .await
            },
        )
        .await
        .map_err(|error| error.display())?;
        let batch = PendingUpload {
            started_at: crate::clock::now_utc(),
            owner,
            body,
            records,
        };
        let bytes = serde_json::to_vec(&batch).map_err(|e| e.to_string())?;
        let expected = old.as_ref().map(|b| b.as_slice());
        #[cfg(target_arch = "wasm32")]
        let freeze =
            secure_store.compare_exchange_records_durable(&key, expected, &bytes, &private_keys);
        #[cfg(not(target_arch = "wasm32"))]
        let freeze = secure_store.compare_exchange_secret_bytes_durable(&key, expected, &bytes);
        if !freeze.await.map_err(|e| e.to_string())? {
            return Err("Another runtime froze a KeyPackage batch".into());
        }
        (batch, bytes)
    };
    let PendingUpload {
        started_at,
        owner,
        body,
        records,
    } = pending;
    if owner.actor_id.as_account_id() != Some(authority)
        || body.actor_id != owner.actor_id
        || body.endpoint.device_id() != Some(device_id)
        || body.agent_key_authorize_event_id.is_some()
        || records.is_empty()
    {
        return Err("Wrong account or device in pending upload".into());
    }
    let now = crate::clock::now_utc();
    let expired = now >= started_at + jiff::SignedDuration::from_hours(24);
    if !expired {
        let target = owner.clone();
        let outcome = crate::transport::auth::with_endpoint_clients(
            base_url,
            session_credential.to_owned(),
            None,
            |clients| async move { clients.mls().publish_key_packages(&body, &target).await },
        )
        .await
        .map_err(|error| error.display())?;
        garth::mls::key_package::accepted_key_package_refs(&records, &outcome)
            .map_err(|e| e.to_string())?;
    }
    // Window expiry does not prove non-use. Keep the init key for verified disposal.
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        let expires_at = record
            .expires_at
            .ok_or_else(|| "KeyPackage has no expiry".to_owned())?;
        entries.push(arkret_sdk::LocalMlsKeyPackageInventoryEntry {
            publication_owner: Some(owner.clone()),
            keypackage_id: record.keypackage_id,
            keypackage_ref: record.keypackage_ref,
            state: if expired || expires_at <= now {
                arkret_sdk::MlsKeyPackageState::Retired
            } else {
                arkret_sdk::MlsKeyPackageState::Published
            },
            has_private_state: true,
            created_at: record.created_at,
            expires_at,
            last_resort: false,
        });
    }
    Ok((entries, Some((key, original))))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MlsWelcomeBootstrapOutcome {
    pub(crate) applied: usize,
}

pub(crate) async fn bootstrap_mls_welcome_for_realm(
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base_url: String,
    session_credential: String,
    actor_id: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    realm_id: String,
    state_store: &crate::runtime::input::StateStoreHandle,
    needs_mls_backup: Option<Cage<bool>>,
) -> Result<MlsWelcomeBootstrapOutcome, String> {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id).map_err(|error| error.to_string())?,
    };
    bootstrap_mls_welcome_for_scope(
        context,
        base_url,
        session_credential,
        actor_id,
        authority,
        device_id,
        scope,
        state_store,
        needs_mls_backup,
    )
    .await
}

/// Drain this device's to-device queue and join every scope it has been
/// Welcomed into.
///
/// A Welcome is no longer an Event and there is no separate Welcome-ref
/// discovery endpoint: the governance Station commits MlsWelcomeDelivery
/// objects in the same transaction as the ak.mls.commit they name and delivers
/// them through the ordinary to-device queue. So the whole bootstrap is: drain
/// the queue into the durable inbox, acknowledge independently durable items, and let
/// the artifact consumer install each accepted Commit independently.
///
/// `scope` only selects which scope this activation reports on. The drain
/// itself is account-wide, because one queue batch can carry deliveries for
/// several scopes and discarding the others would lose them at the ACK.
pub(crate) async fn bootstrap_mls_welcome_for_scope(
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base_url: String,
    session_credential: String,
    actor_id: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    scope: arkret_sdk::ScopeRef,
    state_store: &crate::runtime::input::StateStoreHandle,
    needs_mls_backup: Option<Cage<bool>>,
) -> Result<MlsWelcomeBootstrapOutcome, String> {
    let generation = context.session_generation.get_untracked();
    let owner = context.active_account.get_untracked();
    if owner
        .as_ref()
        .is_none_or(|account| account.authority != authority || account.device_id != device_id)
    {
        return Err("Account or device changed. Open this Realm again.".into());
    }
    let realm_id = scope
        .realm_id()
        .ok_or_else(|| "Welcome requires a Realm scope".to_owned())?
        .to_string();
    if session_credential.trim().is_empty() {
        return Ok(MlsWelcomeBootstrapOutcome::default());
    }

    let api = crate::transport::auth::authed_api_ready(&base_url, session_credential.clone())
        .await
        .map_err(|error| format!("MLS Welcome stream client: {error}"))?;
    let clients = crate::transport::EndpointClients::new(api.clone());
    let keys = clients.keys();
    if !context.session_matches(generation, &owner) {
        return Err("Account or device changed. Open this Realm again.".into());
    }
    let messages = keys
        .receive_device_messages()
        .await
        .map_err(|e| e.to_string())?;
    if !context.session_matches(generation, &owner) {
        return Err("Account or device changed. Open this Realm again.".into());
    }
    messages.validate().map_err(|e| e.to_string())?;
    let delivered = messages.deliveries.len();

    // The durable inbox is the only source the Welcome installer reads, so the
    // batch is journalled before anything is installed or acknowledged.
    let (journalled, selected) =
        crate::mls::welcome_delivery::journal_recipient_batch(state_store, &messages.deliveries)
            .await
            .map_err(|e| e.to_string())?;

    if !context.session_matches(generation, &owner) {
        return Err("Account or device changed. Open this Realm again.".into());
    }
    if !selected.is_empty()
        && messages.lost != Some(true)
        && let Err(error) = keys
            .ack_device_messages(
                &messages
                    .acknowledgement(selected)
                    .map_err(|e| e.to_string())?,
            )
            .await
    {
        tracing::debug!(?error, "failed to acknowledge durable Welcome deliveries");
    }
    if !context.session_matches(generation, &owner) {
        return Err("Account or device changed. Open this Realm again.".into());
    }

    let installed_before =
        state_store.read(|store| store.mls_checkpoint_for_scope(&scope).is_some());
    let pending_welcomes = state_store.read(|store| {
        !crate::mls::welcome_delivery::pending_welcome_deliveries(&store.to_device_inbox())
            .is_empty()
    });
    if pending_welcomes {
        // Enrollment or recovery must already have installed the account MLS
        // root. Re-commit it durably before joining so a page unload cannot
        // leave a snapshot no local secret can open; a Welcome must never mint
        // a replacement root.
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        crate::mls::runtime::ensure_existing_account_mls_secret_durable(
            secure_store.as_ref(),
            &authority,
        )
        .await
        .map_err(|error| format!("durably persisting the account MLS secret failed: {error}"))?;
    }
    let applied = crate::mls::runtime::converge_accepted_mls_artifacts(
        &api,
        state_store,
        &authority,
        &device_id,
    )
    .await?;
    let installed_after =
        state_store.read(|store| store.mls_checkpoint_for_scope(&scope).is_some());

    if applied > 0 {
        let barrier = state_store
            .read(crate::state::LocalStateStore::begin_durable_flush)
            .map_err(|error| format!("begin durable MLS Welcome persist: {error}"))?;
        barrier
            .wait()
            .await
            .map_err(|error| format!("persist MLS Welcome state: {error}"))?;
    }
    let persist_error = state_store.read(|store| store.persist_error());
    if applied > 0
        && let Some(error) = persist_error.as_deref()
    {
        return Err(format!(
            "local state was not durably persisted after MLS Welcome: {error}"
        ));
    }

    if applied > 0
        && let Some(needs_mls_backup) = needs_mls_backup
    {
        // Applying a Welcome imports the local account MLS secret before the
        // user necessarily sends an encrypted message. Back it up with the
        // cached recovery public key when available, otherwise surface the
        // prompt.
        crate::components::maybe_auto_backup_mls_after_encrypted_write(
            context.clone(),
            base_url.clone(),
            session_credential.clone(),
            authority.clone(),
            actor_id.clone(),
            device_id.to_string(),
            state_store.clone(),
            needs_mls_backup,
        )
        .await;
    }

    if applied > 0 {
        // Joining consumed one of this device's published single-use
        // KeyPackages, so refill the inventory before the next invite can
        // fail with `keypackage_unknown`.
        ensure_local_mls_key_package_inventory(
            base_url.clone(),
            session_credential.clone(),
            authority.clone(),
            device_id.clone(),
        )
        .await
        .map_err(|error| error.to_string())?;
    }

    tracing::debug!(
        realm = %realm_id,
        delivered,
        journalled,
        applied,
        joined_this_pass = !installed_before && installed_after,
        "MLS Welcome bootstrap pass finished",
    );
    Ok(MlsWelcomeBootstrapOutcome { applied })
}

#[cfg(test)]
mod tests;
