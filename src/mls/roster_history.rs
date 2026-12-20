//! Inkson adapters for the authenticated roster history engine.
pub(crate) use garth::roster_history::{ClaimEvidence, RosterHistoryPhase, RosterHistoryTask};

pub(crate) async fn advance(
    api: &crate::transport::TransportClient,
    device: &arkret_wire::DeviceId,
    task: &mut RosterHistoryTask,
) -> Result<(), String> {
    let fence =
        crate::transport::auth::AuthoringSessionFence::capture().map_err(|e| e.to_string())?;
    if !fence.belongs_to_account(&task.account) || fence.signer.device_id() != Some(device.as_str())
    {
        return Err("roster task is outside the active signing session".into());
    }
    let http = api.sdk_http_client().map_err(|e| e.to_string())?;
    let source = crate::transport::own_station_results::client_for_http(&http)
        .await
        .map_err(|e| e.to_string())?;
    fence.check_session_identity().map_err(|e| e.to_string())?;
    let mut staged = task.clone();
    garth::roster_history::advance(&source, device, &mut staged).await?;
    fence.check_session_identity().map_err(|e| e.to_string())?;
    *task = staged;
    Ok(())
}
