//! Register / unregister request builders and registration-state
//! reconstruction.
//!
//! Pure structural split out of `push::mod`; behaviour and the wire
//! shape of every request are unchanged.

use arkret_push::PushRegisterDeviceResponseBody;
use chime::{
    ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest, PushRegistrationState,
    build_registration_state, build_unregister_device_request,
};

pub fn build_unregister_request(
    device_id: &str,
    existing: Option<&PushRegistrationState>,
) -> anyhow::Result<ChimePushUnregisterDeviceRequest> {
    let state = existing.ok_or_else(|| anyhow::anyhow!("missing push registration"))?;
    anyhow::ensure!(
        state.device_id == device_id,
        "push registration belongs to another device"
    );
    let account_id = state
        .account_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing push account"))?;
    let push_registration_handle = state
        .push_registration_handle
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing push registration handle"))?;
    Ok(build_unregister_device_request(
        account_id,
        device_id,
        push_registration_handle,
    )?)
}

pub fn registration_state_from_response(
    request: &ChimePushRegisterDeviceRequest,
    response: &PushRegisterDeviceResponseBody,
) -> PushRegistrationState {
    let registered_at =
        arkret_sdk::canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now());

    build_registration_state(request, response, Some(registered_at.as_str()))
}
