//! Resolve signed original references and native-approved current-series replacements.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, ensure};
use arkret_event_draft::EventContentEnvelopesExt as _;
use arkret_models_crypto::EncryptedEnvelopeEncryptionContext;
use arkret_sdk::{BackupId, DeviceId, Hash, KeyBackupSummary};
use garth::own_station_results::{
    HumanPcrCoverage, OwnStationHumanPcrGenesis, PcrHistoryBackupReader,
};

use crate::secure_key_store::SecureKeyStore;
use crate::transport::TransportClient;

async fn catalog(
    api: &TransportClient,
    account: &arkret_sdk::AccountId,
    recipient: &str,
) -> anyhow::Result<(
    BTreeMap<BackupId, KeyBackupSummary>,
    Option<arkret_sdk::BackupSeriesId>,
)> {
    let mut query = arkret_sdk::KeyBackupsListQuery {
        backup_kind: Some(arkret_models_crypto::BackupKind::SecretStorage),
        ..Default::default()
    };
    let mut result = BTreeMap::new();
    let mut cursors = BTreeSet::new();
    let mut basis = None;
    loop {
        let page = api.list_key_backups_page(&query).await?;
        ensure!(
            page.active_series.account_id == *account
                && basis.as_ref().is_none_or(|v| v == &page.active_series),
            "backup catalog changed during historical recovery"
        );
        basis = Some(page.active_series);
        for row in page.backups {
            ensure!(
                row.actor_id == arkret_sdk::ActorId::account(account.clone())
                    && Some(row.backup_kind) == query.backup_kind,
                "backup catalog returned a different subject or kind"
            );
            if row.encryption.recipient_method
                == arkret_sdk::KeyBackupRecipientMethod::RecoveryPublicKey
                && row.encryption.recipient_key_ref.as_deref() == Some(recipient)
            {
                ensure!(
                    result.insert(row.backup_id.clone(), row).is_none(),
                    "duplicate backup metadata across pages"
                );
            }
        }
        if !page.has_more {
            ensure!(
                page.next_cursor.is_none(),
                "terminal backup metadata cursor differs"
            );
            let active = basis.and_then(|s| s.secret_storage.series_id().cloned());
            return Ok((result, active));
        }
        let cursor = page
            .next_cursor
            .context("incomplete backup metadata page")?;
        ensure!(
            cursors.insert(cursor.to_string()),
            "repeated backup metadata cursor"
        );
        query.cursor = Some(cursor);
    }
}

pub(super) async fn restore(
    api: &TransportClient,
    store: &dyn SecureKeyStore,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    device: &DeviceId,
    recipient: &str,
    private: &[u8; 32],
) -> anyhow::Result<BTreeSet<Hash>> {
    let mut restored = BTreeSet::new();
    if coverage
        .pages
        .iter()
        .flat_map(|p| &p.entries)
        .all(|e| e.root_refs.is_empty())
    {
        return Ok(restored);
    }
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    ensure!(
        fence.belongs_to_account(pcr.account()?)
            && fence.signer.device_id() == Some(device.as_str()),
        "historical root download requires this replacement signer"
    );
    let signing_key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: fence
            .signer
            .public_key_multibase()
            .context("missing replacement signing key")?,
    };
    let sign = |bytes: &[u8]| {
        fence
            .check()
            .and_then(|()| Ok(fence.signer.sign_raw(bytes)?))
            .map_err(|error| garth::Error::Protocol(error.to_string()))
    };
    let audience = api.base_url().origin().ascii_serialization();
    let reader = PcrHistoryBackupReader {
        device,
        audience: &audience,
        store,
        signing_key: &signing_key,
        sign_raw: &sign,
        now: &crate::clock::now_utc,
    };
    let (metadata, active) = catalog(api, pcr.account()?, recipient).await?;
    let mut policies = std::collections::HashMap::new();
    for entry in coverage.pages.iter().flat_map(|p| &p.entries) {
        for root in &entry.root_refs {
            if restored.contains(root) {
                continue;
            }
            let original = pcr
                .read_original(&entry.source.event_id)
                .await
                .with_context(|| {
                    super::UnavailableHistoryItem::Original(entry.source.event_id.clone())
                })?;
            ensure!(
                original.reference()? == entry.source,
                super::UnavailableHistoryItem::Original(entry.source.event_id.clone())
            );
            let carriers = original.full()?.event.event_content_envelopes()?;
            let originals: BTreeSet<_> = carriers
                .iter()
                .filter_map(|carrier| {
                    let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                        &carrier.envelope.encryption_context;
                    protection
                        .root_refs
                        .contains(root)
                        .then_some(&protection.backup_refs)
                })
                .flatten()
                .collect();
            ensure!(
                !originals.is_empty(),
                "signed original omits root backup references"
            );
            let candidates = originals.iter().filter_map(|id| metadata.get(*id)).chain(
                metadata.values().filter(|m| {
                    !originals.contains(&m.backup_id) && active.as_ref() == Some(&m.series_id)
                }),
            );
            let unavailable = || super::UnavailableHistoryItem::Root {
                root: root.clone(),
                event: entry.source.event_id.clone(),
            };
            for summary in candidates {
                fence.check()?;
                let selection = std::slice::from_ref(root);
                let block = match original
                    .download_content_root_backup(summary, selection, &reader)
                    .await
                {
                    Ok(block) => block,
                    Err(garth::Error::Api { status: 404, .. }) => continue,
                    Err(error) => return Err(anyhow::Error::from(error).context(unavailable())),
                };
                let reference = block
                    .recovery_policy_ref
                    .as_ref()
                    .context("historical block omitted original recovery policy")?;
                let policy = match policies.entry(reference.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(pcr.read_root_policy(coverage, reference).await?)
                    }
                };
                fence.check()?;
                let imported = original
                    .import_content_root_backup(&block, policy, private, device, selection, store)
                    .await
                    .with_context(unavailable)?;
                ensure!(
                    imported == selection,
                    "historical root import returned a different selection"
                );
                restored.insert(root.clone());
                break;
            }
            ensure!(restored.contains(root), unavailable());
        }
    }
    fence.check()?;
    Ok(restored)
}
