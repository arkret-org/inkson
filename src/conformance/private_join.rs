pub use crate::components::platform_io::write_private_json;
pub use crate::mls::private_admission::custody::{accept, delegate, publish};
pub use crate::mls::private_admission::{
    capture_prepared_original, end_preparation, export_endpoint, export_original, issue,
    prepare_original, prepare_settings, sign_reservation,
};

/// Claim through the ordinary endpoint with the saved original and its preregistered ID.
pub async fn claim(
    http: arkret_sdk::http_client::Client,
    device: &crate::secure_key_store::ActiveDeviceSeedScope,
    original: &arkret_wire::Event,
    join: &arkret_wire::RealmCommit,
) -> anyhow::Result<arkret_sdk::KeyPackagesClaimResponseBody> {
    use anyhow::Context as _;
    anyhow::ensure!(join.event_ref == original.event_id && join.realm_id == original.realm_id);
    let claim = crate::mls::private_admission::load_join(device, original)?
        .context("committer lacks its issued receipt")?;
    let target = claim.target();
    let account = target
        .actor_id
        .as_account_id()
        .context("expected the target account")?;
    let arkret_wire::MlsWelcomeRecipientEndpoint::Device { device_id } = &target.endpoint else {
        anyhow::bail!("expected a target device")
    };
    crate::transport::EndpointClients::from_http(http)
        .mls()
        .claim_key_package(
            account.principal_id.as_str(),
            &original.scope_ref,
            device.authority.principal_id.as_str(),
            device.device_id.as_str(),
            Some(account.station_id.as_str()),
            &claim.request_id,
            Some(device_id.as_str()),
            original.scope_ref.canonical_mls_group_id()?.as_str(),
            None,
            Some(&join.commit_id),
            Some(&claim.authority),
        )
        .await
}

use crate::sync_engine::NativeAccountHost;

fn transport(host: &NativeAccountHost) -> crate::transport::TransportClient {
    crate::transport::TransportClient::from_http(
        host.call_http_client(),
        crate::transport::RequestContext::new(""),
    )
}

/// Drive the normal Realm admission pass with the native host's authenticated account.
pub async fn admit_joined_members(
    host: &NativeAccountHost,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<()> {
    let outcome = crate::mls::admission_reconcile::reconcile_account_mls_admissions(
        &transport(host),
        &host.state_store_handle(),
        realm.to_string(),
        &host.active_account_context(),
    )
    .await?;
    anyhow::ensure!(
        outcome.admitted == 1 && outcome.deferred == 0,
        "expected one admission, got {} admitted and {} deferred",
        outcome.admitted,
        outcome.deferred
    );
    Ok(())
}

/// Read the actual occupied leaves of the installed, device-encrypted group.
pub fn group_members(
    host: &NativeAccountHost,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<Vec<arkret_sdk::ActorId>> {
    use anyhow::Context as _;
    let account = host.active_account_context();
    crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
        &host.state_store(),
        crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        realm.as_str(),
        &account.authority,
        &account.device_id,
    )
    .context("could not restore the native group's occupied leaves")
}

/// Run the ordinary recipient installer, then read its durable checkpoint and exact signed
/// delivery.
pub async fn installed_welcome(
    host: &NativeAccountHost,
    realm: &arkret_sdk::RealmId,
    claim: &arkret_wire::KeypackageClaimId,
) -> anyhow::Result<Option<arkret_wire::MlsWelcomeDelivery>> {
    use anyhow::Context as _;
    let state = host.state_store_handle();
    let account = host.active_account_context();
    crate::mls::runtime::converge_accepted_mls_artifacts(
        &transport(host),
        &state,
        &account.authority,
        &account.device_id,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    let messages = state.read(|s| s.to_device_inbox());
    let Some(delivery) =
        crate::mls::welcome_delivery::welcome_deliveries_for_realm(&messages, realm.as_str())
            .into_iter()
            .find(|delivery| &delivery.keypackage_claim_ref == claim)
    else {
        return Ok(None);
    };
    if !state
        .read(|s| s.installed_welcome_matches(&delivery))
        .map_err(anyhow::Error::msg)?
    {
        return Ok(None);
    }
    let checkpoint = crate::mls::read_durable_checkpoint(&state, &delivery.effective_scope)
        .await?
        .context("recipient lacks its installed MLS checkpoint")?;
    anyhow::ensure!(
        checkpoint.group_state_event_id.as_ref() == Some(&delivery.commit_event_ref),
        "installed checkpoint names a different MLS Commit"
    );
    Ok(Some(delivery))
}
