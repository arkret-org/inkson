//! Verify the original Agent PCR under its current Human custodian device.
use anyhow::Context as _;
use arkret_event_draft::EventPayloadExt as _;
use arkret_sdk::MlsWelcomeRecipientEndpoint;
use garth::mls::content_roots::ContentRootVault;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingCustody {
    approval: arkret_sdk::Event,
    frozen: Option<FrozenCustody>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenCustody {
    preparation: arkret_models_crypto::ContentRecoveryPreparation,
    sealed_bytes: Vec<u8>,
    event: arkret_sdk::Event,
}

fn pending_prefix(
    active: &crate::secure_key_store::ActiveDeviceSeedScope,
) -> anyhow::Result<String> {
    let hash = arkret_sdk::canonical::canonical_sha256(&(&active.authority, &active.device_id))?;
    Ok(format!("agent-custody-pending/v1/{hash}/"))
}

pub(super) async fn remember(approval: &arkret_sdk::Event) -> anyhow::Result<()> {
    let active =
        crate::secure_key_store::active_device_seed_scope().context("missing approval device")?;
    let key = format!("{}{}", pending_prefix(&active)?, approval.event_id);
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let pending = PendingCustody {
        approval: approval.clone(),
        frozen: None,
    };
    if !secure
        .compare_exchange_secret_bytes_durable(&key, None, &serde_json::to_vec(&pending)?)
        .await?
    {
        let bytes = secure
            .read_secret_bytes_durable(&key)
            .await?
            .context("pending approval disappeared")?;
        let saved: PendingCustody = serde_json::from_slice(bytes.as_slice())?;
        anyhow::ensure!(
            saved.approval == *approval,
            "pending custody original changed"
        );
    }
    Ok(())
}

pub(super) fn pending_keys() -> anyhow::Result<Vec<String>> {
    let Some(active) = crate::secure_key_store::active_device_seed_scope() else {
        return Ok(vec![]);
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    Ok(secure.list_secret_keys(Some(&pending_prefix(&active)?))?)
}

pub(super) async fn resume(
    http: &arkret_sdk::http_client::Client,
    state: &crate::runtime::input::StateStoreHandle,
    keys: Vec<String>,
) -> anyhow::Result<()> {
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    for key in keys {
        let Some(bytes) = secure.read_secret_bytes_durable(&key).await? else {
            continue;
        };
        let mut pending: PendingCustody = serde_json::from_slice(bytes.as_slice())?;
        if publish_empty_delivery(http, state, &key, &mut pending, bytes.as_slice()).await? {
            secure.delete_secret_durable(&key).await?;
        }
    }
    Ok(())
}

async fn publish_empty_delivery(
    http: &arkret_sdk::http_client::Client,
    state: &crate::runtime::input::StateStoreHandle,
    key: &str,
    pending: &mut PendingCustody,
    expected: &[u8],
) -> anyhow::Result<bool> {
    let approval = pending.approval.clone();
    let agent = approval
        .actor_id
        .as_account_id()
        .context("missing Agent account")?;
    let realm = &approval.realm_id;
    let authorization = &approval.event_id;
    let source = crate::transport::own_station_results::client_for_http(http).await?;
    let active = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("custodian device unavailable"))?;
    anyhow::ensure!(
        source.session()?.account_id() == &active.authority,
        "custodian device changed"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let actor = arkret_sdk::ActorId::account(active.authority);
    let endpoint = MlsWelcomeRecipientEndpoint::Device {
        device_id: active.device_id,
    };
    let vault = ContentRootVault::new(secure.as_ref(), &actor, &endpoint);
    // Pair activation can precede the Station's asynchronous inventory freeze.
    let Some(pages) = garth::own_station_results::read_agent_custody_coverage(
        &source,
        agent,
        realm,
        authorization,
        async |full| {
            crate::mls::history_exchange::verify_recovered_original(&source, state, full)
                .await
                .map_err(|error| garth::Error::Protocol(error.to_string()))?;
            source.check_session()?;
            vault.retain_recovery_original(full).await?;
            source.check_session()?;
            Ok::<(), garth::Error>(())
        },
    )
    .await?
    else {
        return Ok(false);
    };
    for entry in pages.iter().flat_map(|page| &page.entries) {
        for reference in &entry.blob_refs {
            source.check_session()?;
            if vault.recovered_blob(reference).await?.is_none() {
                let bytes = http.blob_download(reference, None).await?;
                source.check_session()?;
                vault.retain_recovery_blob(reference, &bytes).await?;
            }
        }
    }
    source.check_session()?;
    let prep = http.self_mls_content_recovery(authorization).await?;
    source.check_session()?;
    if prep.agent_delivery.is_some() {
        return Ok(true);
    }
    let (_, inventory) =
        garth::own_station_results::read_prepared_recovery_inventory(&source, &prep).await?;
    let head = pages
        .last()
        .context("missing Agent control history coverage")?;
    anyhow::ensure!(head.cut == prep.pcr_cut, "replacement cut changed");
    // This flow handles verified control-only history. Protected content must
    // retain its existing pending state until it has actually been recovered.
    if !inventory.entries.is_empty()
        || pages.iter().any(|page| {
            !page.backup_refs.is_empty()
                || page
                    .entries
                    .iter()
                    .any(|entry| !entry.root_refs.is_empty() || !entry.blob_refs.is_empty())
        })
    {
        return Ok(false);
    }
    let catalog = http
        .list_key_backups(&arkret_sdk::KeyBackupsListQuery {
            agent_id: Some(agent.principal_id.clone()),
            backup_kind: Some(arkret_models_crypto::BackupKind::SecretStorage),
            ..Default::default()
        })
        .await?;
    source.check_session()?;
    if catalog.active_series.account_id != *agent || !catalog.backups.is_empty() || catalog.has_more
    {
        return Ok(false);
    }
    let recipient = approval
        .as_agent_key_authorize()?
        .runtime_attestation
        .and_then(|a| a.recipient_hpke_key_base64url)
        .context("approved replacement has no delivery key")?;
    let submitter = crate::event_submit::EventSubmitter::new(http.clone())
        .with_state_store(state.clone())
        .with_authority(source.session()?.account_id().clone());
    if pending.frozen.is_none() {
        let sealed = arkret_crypto::content_history::seal_agent_recovery_manifest(
            &prep,
            &arkret_sdk::canonical::base64url_decode(recipient.as_str())?,
            b"[]",
        )?;
        let sealed_manifest_ref = arkret_sdk::BlobRef::from_bytes(&sealed);
        let record = arkret_models_crypto::AgentCustodianRecovery {
            replacement: prep.replacement.clone(),
            pcr_cut: head.cut.clone(),
            coverage_head_digest: head.page_digest.clone(),
            verified_event_count: pages.iter().map(|p| p.entries.len() as u64).sum(),
            sealed_manifest_ref,
        };
        let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::MlsHistoryRecovery,
        >(
            arkret_sdk::ScopeRef::realm(realm.clone()),
            approval.actor_id.clone(),
            arkret_models_crypto::HistoryRecoveryProgress::Custodian(record),
        )
        .build_sdk_event("inkson")?
        .with_executed_by(actor)
        .with_authorization_ref(
            approval
                .authorization_ref
                .clone()
                .context("missing controller delegation")?,
        );
        let authored = submitter.author_for_direct_submission(&operation).await?;
        source.check_session()?;
        pending.frozen = Some(FrozenCustody {
            preparation: prep.clone(),
            sealed_bytes: sealed,
            event: authored.event().clone(),
        });
        let bytes = serde_json::to_vec(pending)?;
        anyhow::ensure!(
            secure
                .compare_exchange_secret_bytes_durable(key, Some(expected), &bytes)
                .await?,
            "pending custody changed before the original was frozen"
        );
        source.check_session()?;
    }
    let frozen = pending
        .frozen
        .as_ref()
        .context("custody original was not frozen")?;
    frozen.preparation.validate_for_episode(
        authorization,
        &prep.replacement,
        &prep.pcr_cut,
        None,
    )?;
    anyhow::ensure!(
        frozen.preparation.inventory_blob_ref == prep.inventory_blob_ref,
        "frozen custody inventory changed"
    );
    let arkret_models_crypto::HistoryRecoveryProgress::Custodian(record) =
        frozen.event.as_mls_history_progress()?
    else {
        anyhow::bail!("frozen custody has another progress kind");
    };
    anyhow::ensure!(
        record.coverage_head_digest == head.page_digest
            && record.verified_event_count
                == pages.iter().map(|p| p.entries.len() as u64).sum::<u64>()
            && record.sealed_manifest_ref == arkret_sdk::BlobRef::from_bytes(&frozen.sealed_bytes),
        "frozen custody differs from its verified originals or sealed bytes"
    );
    let staged = http
        .stage_agent_recovery_manifest(authorization, &frozen.sealed_bytes)
        .await?;
    source.check_session()?;
    anyhow::ensure!(
        staged == record.sealed_manifest_ref,
        "Station staged another ciphertext"
    );
    let authored = arkret_sdk::AuthoredEvent::from_verified_with_digest_suite(
        frozen.event.clone(),
        realm.digest_suite_code().digest_suite(),
    )?;
    submitter
        .submit_signed_sdk_events_in_order(&[authored])
        .await?;
    source.check_session()?;
    Ok(false) // Remove the local operation after GET exposes the accepted delivery.
}
