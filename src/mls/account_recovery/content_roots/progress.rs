//! Read the holder's own recovery progress after reload or sign-in.
use anyhow::{Context as _, Result, ensure};
use arkret_models_crypto::ContentRecoveryPreparationState;
use arkret_sdk::{AccountId, ActorId, DeviceId, MlsWelcomeRecipientEndpoint};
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
    let trust = super::super::rotation_transaction::current_controller_backup_trust_anchor(
        &http,
        account,
        device.as_str(),
    )
    .await?;
    let actor = ActorId::account(account.clone());
    let endpoint = MlsWelcomeRecipientEndpoint::Device {
        device_id: device.clone(),
    };
    let principal = source
        .current_principal(&arkret_sdk::CurrentPrincipalRequestBody {
            account_id: account.clone(),
            request_id: arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()),
        })
        .await?;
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
        .replacement_coverage(device, &trust.authorize_event_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("replacement no longer matches the recovery episode"))?;
    ensure!(
        Some(&coverage.inventory_blob_ref) == status.inventory_blob_ref.as_ref(),
        "prepared inventory changed"
    );
    let vault = ContentRootVault::new(secure, &actor, &endpoint);
    let mut restored = 0;
    let mut total = 0;
    for entry in coverage.pages.iter().flat_map(|p| &p.entries) {
        total += 1;
        if vault.recovered_original(&entry.source).await?.is_none() {
            continue;
        }
        let mut complete = true;
        for reference in &entry.blob_refs {
            if vault.recovered_blob(reference).await?.is_none() {
                complete = false;
                break;
            }
        }
        for reference in &entry.root_refs {
            if vault.root(reference).await?.is_none() {
                complete = false;
                break;
            }
        }
        restored += u64::from(complete);
    }
    source.check_session()?;
    Ok(Some(PersonalHistoryProgress::Prepared {
        restored,
        total,
        groups: coverage.inventory.entries.len(),
        cleanup_verified: if let Some(id) =
            vault.ready_checkpoint(&trust.authorize_event_id).await?
        {
            use arkret_event_draft::EventPayloadExt as _;
            let original = pcr.read_original(&id).await?;
            let signed = original.full()?.event.as_mls_history_recovery()?;
            ensure!(
                signed.state == arkret_models_crypto::ContentRecoveryState::Ready
                    && signed.cleanup_completed
                    && coverage
                        .pages
                        .last()
                        .is_some_and(|page| page.page_digest == signed.coverage_head_digest)
                    && signed.inventory_blob_ref == coverage.inventory_blob_ref
                    && signed.replacement == coverage.inventory.replacement
                    && signed.pcr_cut == coverage.inventory.pcr_cut
                    && signed.restored_event_count == total,
                "stored ready checkpoint differs from the current recovery"
            );
            let reference = signed
                .cleanup_blob_ref
                .context("ready checkpoint lacks cleanup evidence")?;
            if let Some(bytes) = vault.recovered_blob(&reference).await? {
                let cleanup = serde_json::from_slice(&bytes)?;
                let digest = arkret_crypto::content_history::recovery_cleanup_digest(
                    &coverage.inventory,
                    &cleanup,
                )?;
                ensure!(
                    signed.cleanup_inventory_digest.as_ref() == Some(&digest),
                    "stored cleanup evidence differs from the replacement's signed checkpoint"
                );
                restored == total
            } else {
                false
            }
        } else {
            false
        },
    }))
}
