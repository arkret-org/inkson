//! Account security transport helpers (`G-09`):
//! - SessionGrant revocation (`ak.gate.account.command.revoke_session.v1`)
//! - Subscription cursor revocation (`ak.self.account.command.cursor_revoke.v1`)
use crate::transport::TransportClient;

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
        proof: None,
    };
    request.validate_shape()?;
    Ok(request)
}

/// Build a validated `AccountCursorRevokeRequestBody` for revoking a
/// subscription cursor without affecting unrelated devices.
pub fn build_cursor_revoke_request(
    cursor: &str,
    scope: arkret_models_identity::CursorRevokeScope,
) -> anyhow::Result<arkret_models_identity::AccountCursorRevokeRequestBody> {
    let cursor = cursor.trim();
    anyhow::ensure!(!cursor.is_empty(), "cursor must not be empty");
    Ok(arkret_models_identity::AccountCursorRevokeRequestBody {
        cursor: cursor.to_owned(),
        reason_code: arkret_sdk::ReasonCode::from_wire("user_revoked"),
        revoke_scope: scope,
    })
}

impl TransportClient {
    /// Revoke an account subscription cursor.
    pub async fn revoke_account_cursor(
        &self,
        request: &arkret_models_identity::AccountCursorRevokeRequestBody,
    ) -> anyhow::Result<arkret_models_identity::AccountCursorRevokeResponseBody> {
        self.sdk_http_client()?
            .account_cursor_revoke(request)
            .await
            .map_err(anyhow::Error::from)
    }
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

    #[test]
    fn cursor_revoke_requires_non_empty_cursor() {
        assert!(
            build_cursor_revoke_request(
                "   ",
                arkret_models_identity::CursorRevokeScope::ThisCursor
            )
            .is_err()
        );
        assert!(
            build_cursor_revoke_request(
                "cur_abc123",
                arkret_models_identity::CursorRevokeScope::ThisCursor
            )
            .is_ok()
        );
    }
}
