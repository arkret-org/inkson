//! Verify the original Agent PCR under its current Human custodian device.
use anyhow::Context as _;
use arkret_event_draft::EventPayloadExt as _;
use arkret_sdk::MlsWelcomeRecipientEndpoint;
use garth::mls::content_roots::ContentRootVault;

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
    secure
        .store_secret_bytes_durable(&key, &serde_json::to_vec(approval)?)
        .await?;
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
        let approval = serde_json::from_slice(bytes.as_slice())?;
        if publish_empty_delivery(http, state, &approval).await? {
            secure.delete_secret_durable(&key).await?;
        }
    }
    Ok(())
}

async fn publish_empty_delivery(
    http: &arkret_sdk::http_client::Client,
    state: &crate::runtime::input::StateStoreHandle,
    approval: &arkret_sdk::Event,
) -> anyhow::Result<bool> {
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
        return Ok(true);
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
        return Ok(true);
    }
    let recipient = approval
        .as_agent_key_authorize()?
        .runtime_attestation
        .and_then(|a| a.recipient_hpke_key_base64url)
        .context("approved replacement has no delivery key")?;
    let sealed = arkret_crypto::content_history::seal_agent_recovery_manifest(
        &prep,
        &arkret_sdk::canonical::base64url_decode(recipient.as_str())?,
        b"[]",
    )?;
    let sealed_manifest_ref = http
        .stage_agent_recovery_manifest(authorization, &sealed)
        .await?;
    source.check_session()?;
    let record = arkret_models_crypto::AgentCustodianRecovery {
        replacement: prep.replacement,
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
    crate::event_submit::EventSubmitter::new(http.clone())
        .with_state_store(state.clone())
        .with_authority(source.session()?.account_id().clone())
        .submit_sdk_event(&operation)
        .await?;
    Ok(false) // Remove the local operation after GET exposes the accepted delivery.
}
