//! Read the holder's own recovery progress after reload or sign-in.
use anyhow::{Context as _, Result, ensure};
use arkret_models_crypto::ContentRecoveryPreparationState;
use arkret_sdk::{AccountId, ActorId, DeviceId, EndpointId};
use garth::mls::content_roots::ContentRootVault;

pub(crate) enum PersonalHistoryProgress {
    Preparing,
    Prepared {
        restored: u64,
        total: u64,
        groups: usize,
        cleanup_verified: bool,
    },
}

pub(crate) async fn personal_history_progress(
    api: &crate::transport::TransportClient,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
) -> Result<Option<PersonalHistoryProgress>> {
    let http = api.sdk_http_client()?;
    let source = crate::transport::own_station_results::client_for_http(&http).await?;
    let trust = super::super::device_revoke::current_controller_backup_trust_anchor(
        &http,
        account,
        device.as_str(),
    )
    .await?;
    let actor = ActorId::account(account.clone());
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    let principal = source.current_principal(account).await?;
    let pcr =
        garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal).await?;
    let Some(status) = pcr
        .replacement_preparation(device, &trust.authorize_event_id)
        .await?
    else {
        return Ok(None);
    };
    if status.state == ContentRecoveryPreparationState::Pending {
        return Ok(Some(PersonalHistoryProgress::Preparing));
    }
    let coverage = pcr
        .replacement_coverage_durable(device, &trust.authorize_event_id, secure)
        .await?
        .ok_or_else(|| anyhow::anyhow!("replacement no longer matches the recovery episode"))?;
    ensure!(
        Some(&coverage.inventory_blob_ref) == status.inventory_blob_ref.as_ref(),
        "prepared inventory changed"
    );
    let vault = ContentRootVault::new(secure, &actor, &endpoint);
    // The coverage read above verifies the complete native prefix before
    // returning. The signed isolation checkpoint tracks a separate outcome.
    let total = coverage
        .inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .context("invalid verified PCR position")?;
    let restored = total;
    source.check_session()?;
    Ok(Some(PersonalHistoryProgress::Prepared {
        restored,
        total,
        groups: coverage.inventory.entries.len(),
        cleanup_verified: verified_ready(&pcr, &coverage, &vault, total).await?,
    }))
}

/// A previously accepted isolation result stays bound to its original episode.
/// Local control history has to be verified independently before this call.
pub(super) async fn verified_ready(
    pcr: &garth::own_station_results::OwnStationHumanPcrGenesis,
    coverage: &garth::own_station_results::HumanPcrCoverage,
    vault: &ContentRootVault<'_>,
    total: u64,
) -> Result<bool> {
    use arkret_event_draft::EventPayloadExt as _;
    let Some(id) = vault
        .ready_checkpoint(&coverage.inventory.replacement.authorization_event_ref)
        .await?
    else {
        return Ok(false);
    };
    let original = pcr
        .read_original(&id)
        .await
        .map_err(|_| anyhow::Error::new(super::UnavailableHistoryItem::Original(id.clone())))?;
    let signed = original.full()?.event.as_mls_history_recovery()?;
    ensure!(
        signed.state == arkret_models_crypto::ContentRecoveryState::Ready
            && signed.inventory_blob_ref == coverage.inventory_blob_ref
            && signed.replacement == coverage.inventory.replacement
            && signed.pcr_cut == coverage.inventory.pcr_cut
            && signed.restored_event_count <= total,
        "stored ready checkpoint differs from the current recovery"
    );
    let reference = signed
        .cleanup_blob_ref
        .context("ready checkpoint lacks cleanup evidence")?;
    let bytes = vault.recovered_blob(&reference).await?.ok_or_else(|| {
        anyhow::Error::new(super::UnavailableHistoryItem::Blob {
            reference,
            event: id,
        })
    })?;
    let cleanup = serde_json::from_slice(&bytes)?;
    arkret_crypto::content_history::recovery_cleanup_digest(&coverage.inventory, &cleanup)?;
    Ok(true)
}
