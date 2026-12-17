//! Account security transport helpers (`G-09`):
//! - SessionGrant revocation (`ak.gate.account.session_grant.command.revoke.v1`)

/// Build a validated `SessionRevokeRequestBody` targeting either one
/// `SessionGrantId`, one `DeviceId`, or all sessions.
pub fn build_session_revoke_request(
    target_session_grant_id: Option<arkret_sdk::SessionGrantId>,
    target_device_id: Option<arkret_sdk::DeviceId>,
    all_sessions: bool,
) -> anyhow::Result<arkret_models_collaboration::account_lifecycle::SessionRevokeRequestBody> {
    let request = arkret_models_collaboration::account_lifecycle::SessionRevokeRequestBody {
        target_session_grant_id,
        target_device_id,
        all_sessions: all_sessions.then_some(true),
        request_id: arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()),
    };
    request.validate_shape()?;
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_revoke_rejects_conflicting_targets_and_accepts_single_target() {
        let device =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        assert!(build_session_revoke_request(None, Some(device.clone()), false).is_ok());
        assert!(build_session_revoke_request(None, None, true).is_ok());
        assert!(build_session_revoke_request(None, Some(device), true).is_err());
    }
}
