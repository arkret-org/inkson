use anyhow::{Context, Result, anyhow};
use arkret_models_crypto::BackupKind;
pub(super) use arkret_models_kernel::events_payloads::key_backup::ControllerBackupTrustAnchor;
use arkret_models_kernel::events_payloads::key_backup::resolve_controller_backup_trust_anchor;
use arkret_wire::{BackupSeriesId, Base64UrlString, Did};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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

pub(crate) async fn revoke_device(
    api: &crate::transport::TransportClient,
    authority: &arkret_sdk::AccountId,
    current_device_id: &str,
    target_device_id: &str,
) -> Result<()> {
    anyhow::ensure!(
        current_device_id != target_device_id,
        "a device cannot revoke itself"
    );
    let http = api.sdk_http_client()?;
    let control_realm =
        crate::identity::principal_control::resolve_accepted_for_authority(&http, authority)
            .await?;
    let trust = current_controller_backup_trust_anchor(&http, authority, current_device_id).await?;
    let operation = crate::operation::ak_ops::device_revoke(
        control_realm.as_str(),
        authority,
        target_device_id,
        current_device_id,
        "user_request",
    )?
    .build_sdk_event(current_device_id)?;
    let gate = approval_client(api).await?;
    api.event_submitter()?
        .submit_device_revoke(
            &operation,
            &gate,
            arkret_sdk::DeviceId::new(current_device_id.to_owned())?,
            trust.generation_ref,
        )
        .await?;
    Ok(())
}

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
    kind: BackupKind,
    series_id: &str,
    current: &arkret_sdk::BackupActiveSeriesPointer,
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
    anyhow::ensure!(
        kind == BackupKind::SecretStorage,
        "only secret storage has a selectable series"
    );
    let series = BackupSeriesId::new(series_id.to_owned())?;
    let previous_series_ids = current
        .previous_series_for(&series)
        .context("erase retained backup series before switching")?;
    let (expected, pointer_version) = match current {
        arkret_sdk::BackupActiveSeriesPointer::Absent {} => (None, 1),
        arkret_sdk::BackupActiveSeriesPointer::Active {
            current_commit_id,
            series_pointer_revision,
            ..
        } => (
            Some(current_commit_id.clone()),
            series_pointer_revision
                .checked_add(1)
                .context("series pointer exhausted")?,
        ),
    };
    let backup_kind = kind;
    let unsigned = arkret_sdk::UnsignedKeyBackupActiveSeries::new(
        arkret_sdk::ActorId::account(account_id.clone()),
        backup_kind,
        series,
        expected,
        pointer_version,
        previous_series_ids,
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

#[cfg(test)]
mod tests;
