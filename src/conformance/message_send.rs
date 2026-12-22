//! Native access to the ordinary product message path, with no alternate author.
use garth::OutboundQueueStore as _;

pub use crate::event_submit::conformance_transport::MessageResponseLoss;

/// Run the real MLS ratchet and durability barrier, then the same local author,
/// signing, queue and submit entry used by the composer. The host must already
/// own its accepted group and authenticated device session.
pub async fn send_native_ordinary_mls_message(
    host: &crate::sync_engine::NativeAccountHost,
    realm: &arkret_sdk::RealmId,
    strand: &arkret_sdk::StrandId,
    body: &str,
) -> anyhow::Result<crate::models::EventSubmissionProgress> {
    let account = host.active_account_context();
    let api = crate::transport::TransportClient::from_http(
        host.call_http_client(),
        crate::transport::RequestContext::new(""),
    );
    crate::views::chat::model::send_ordinary_mls_block(
        &api,
        host.state_store_handle(),
        realm,
        strand,
        &account.authority,
        &account.device_id,
        arkret_sdk::ContentBlock::text(body),
    )
    .await
}

/// Inspect the ordinary protected durable queue without replacing its store.
pub async fn native_ordinary_outbound_snapshot(
    host: &crate::sync_engine::NativeAccountHost,
) -> anyhow::Result<garth::SendQueueSnapshot> {
    let account = host.active_account_context();
    Ok(crate::outbound_store::InksonOutboundStore::open(
        &account.authority,
        crate::outbound_store::OutboundLane::Standard,
    )?
    .mutate_outbound(|queue| Ok(queue.snapshot()))
    .await?)
}

/// Resume the product drain. This does not encrypt, author or sign an Event.
pub async fn drain_native_ordinary_messages(
    host: &crate::sync_engine::NativeAccountHost,
) -> anyhow::Result<usize> {
    crate::event_submit::EventSubmitter::new(host.call_http_client())
        .with_authority(host.active_account_context().authority)
        .with_state_store(host.state_store_handle())
        .drain_outbound()
        .await
}

/// Return actual private provider bytes only to the native conformance caller.
pub fn native_private_mls_record(
    host: &crate::sync_engine::NativeAccountHost,
    scope: &arkret_sdk::ScopeRef,
) -> anyhow::Result<arkret_sdk::MlsGroupStateRecord> {
    let account = host.active_account_context();
    let checkpoint = host
        .state_store()
        .mls_checkpoint_for_scope(scope)
        .ok_or_else(|| anyhow::anyhow!("private checkpoint absent"))?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret = crate::mls::runtime::load_device_checkpoint_secret(
        secure.as_ref(),
        &account.authority,
        &account.device_id,
    )?;
    let group = crate::mls::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)?;
    Ok(group.export_state_record()?)
}
