//! Verify the original Agent PCR under its current Human custodian device.
use arkret_sdk::{AccountId, EventId, MlsWelcomeRecipientEndpoint, RealmId};
use garth::mls::content_roots::ContentRootVault;

pub(super) async fn retain_originals(
    http: &arkret_sdk::http_client::Client,
    state: &crate::runtime::input::StateStoreHandle,
    agent: &AccountId,
    realm: &RealmId,
    authorization: &EventId,
) -> anyhow::Result<()> {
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
    let mut schedule = arkret_retry::RetrySchedule::arkret_default();
    let pages = loop {
        if let Some(pages) = garth::own_station_results::read_agent_custody_coverage(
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
        {
            break pages;
        }
        crate::runtime_helpers::sleep_for(schedule.next_delay_with_hint(None)).await;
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
    Ok(())
}
