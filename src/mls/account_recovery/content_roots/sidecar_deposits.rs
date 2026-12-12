//! Owner recovery of Agent deposits. The private series never participates
//! in selection or verification of the owner's active backup chain.
use anyhow::{Result, ensure};
use arkret_sdk::{BackupActiveSeriesState, KeyBackup, KeyBackupSummary, ScopeRef};

use super::super::current_basis::ConfirmedBackupBasis;

fn private_item(summary: &KeyBackupSummary) -> bool {
    let [item] = summary.contents.as_slice() else {
        return false;
    };
    item.capture_segment.is_some()
        || item
            .root_context
            .as_ref()
            .is_some_and(|root| matches!(root.effective_scope, ScopeRef::Sidecar { .. }))
}

#[derive(Default)]
pub(super) struct Deposits {
    pub(super) originals: Vec<(KeyBackup, ed25519_dalek::VerifyingKey)>,
    pub(super) replacements: Vec<arkret_sdk::BackupId>,
}

pub(super) async fn unlock(
    api: &crate::transport::TransportClient,
    http: &arkret_sdk::http_client::Client,
    current: &BackupActiveSeriesState,
    device: &arkret_sdk::DeviceId,
    basis: &ConfirmedBackupBasis,
    active: &[KeyBackup],
    target: Option<&arkret_models_crypto::CallCaptureSegmentCoordinates>,
) -> Result<Deposits> {
    let mut query = arkret_sdk::KeyBackupsListQuery {
        series_id: None,
        backup_kind: Some(arkret_sdk::BackupKind::SecretStorage),
        agent_id: None,
        limit: Some(200),
        cursor: None,
    };
    let account = &current.account_id;
    let audience = api
        .endpoint("_arkret/self/keys/backups")?
        .origin()
        .ascii_serialization();
    let mut seen = std::collections::BTreeSet::new();
    let mut deposits = Deposits::default();
    let mut bytes = 0usize;
    loop {
        basis.check()?;
        let page = http.list_key_backups(&query).await?;
        basis.check()?;
        ensure!(
            &page.active_series == current,
            "backup pointers changed during private recovery"
        );
        bytes = bytes.saturating_add(serde_json::to_vec(&page)?.len());
        ensure!(
            bytes <= 8 * 1024 * 1024,
            "private recovery inventory exceeds the metadata budget"
        );
        for summary in page.backups {
            if let Some(coords) = target
                && !matches!(summary.contents.as_slice(),[item] if item.capture_segment.as_ref()==Some(coords))
            {
                continue;
            }
            if Some(&summary.series_id) == garth::mls::backup_selection::active_series_id(current)
                || summary.device_id.is_some()
                || !private_item(&summary)
            {
                continue;
            }
            ensure!(
                summary.actor_id.as_account_id() == Some(account),
                "private backup belongs to another owner"
            );
            if let Some(replacement) = &summary.replaced_by_backup_id {
                ensure!(
                    active.iter().any(|packet| &packet.backup_id == replacement
                        && packet.actor_id == summary.actor_id
                        && packet.signature_proof.device_id.is_some()
                        && packet
                            .signature_proof
                            .agent_authorization_event_ref
                            .is_none()
                        && packet.contents == summary.contents),
                    "private replacement is not in the accepted owner series"
                );
                deposits.replacements.push(replacement.clone());
                continue;
            }
            let signer = crate::event_signer::active_signer()
                .ok_or_else(|| anyhow::anyhow!("private unlock requires the current device"))?;
            basis.check()?;
            let challenge = http
                .issue_key_backup_unlock_challenge(
                    &summary.backup_id,
                    &arkret_sdk::KeysBackupsIssueUnlockChallengeRequestBody {
                        subject_actor_id: None,
                        custody_authorization_ref: None,
                        content_history: None,
                        request_id: arkret_sdk::RequestId::new(format!(
                            "ak:request:{}",
                            crate::operation::uuid_v7()
                        ))
                        .map_err(anyhow::Error::msg)?,
                    },
                )
                .await?;
            basis.check()?;
            let proof = crate::key_backup::build_key_backup_unlock_proof(
                &summary,
                account.principal_id.as_str(),
                device.as_str(),
                None,
                Some(&challenge),
                &audience,
                &signer,
            )?;
            let response = http
                .unlock_key_backup_response(
                    &summary.backup_id,
                    &arkret_sdk::KeysBackupsUnlockRequestBody { proof },
                )
                .await?;
            basis.check()?;
            let arkret_models_integration::KeysBackupsUnlockResponseBody::Sidecar(receipt) =
                response
            else {
                anyhow::bail!("missing private deposit signature evidence")
            };
            ensure!(
                crate::key_backup::backup_matches_summary(&receipt.backup, &summary)
                    && receipt.backup.contents == summary.contents,
                "private unlock differs from accepted metadata"
            );
            arkret_sdk::http_client::verify_sidecar_deposit(&receipt)?;
            let bytes = arkret_sdk::base64url_decode(
                receipt.deposit_signer_key.public_key_base64url.as_str(),
            )?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes.as_slice().try_into()?)?;
            deposits.originals.push((receipt.backup, key));
        }
        let Some(cursor) = page.next_cursor else {
            break;
        };
        ensure!(
            seen.insert(cursor.to_string()),
            "private recovery repeated a cursor"
        );
        query.cursor = Some(cursor);
    }
    Ok(deposits)
}
