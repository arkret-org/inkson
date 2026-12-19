//! Runtime key feedback and device-backed certificate issuance.

use arkret_models_collaboration::agent_operations::KeyState;

/// Submission phase rendered on the Runtime Key section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum RuntimeKeyOpState {
    #[default]
    Idle,
    Submitting,
    Accepted(String),
    Rejected(String),
}

pub(super) async fn reconfirm_authorization(
    http: &arkret_sdk::http_client::Client,
    state: &KeyState,
    selected: &str,
    fence: &crate::transport::auth::AuthoringSessionFence,
) -> anyhow::Result<arkret_event_draft::EventIntent> {
    let renewal = garth::agent_runtime::prepare_reconfirmation(state, selected)?;
    let subject = renewal.subject().clone();
    let (frozen, proof) = crate::identity::endpoint_issuance::gather_reconfirmation(
        http,
        &state.controller_account_id,
        subject.clone(),
        renewal.generation(),
    )
    .await?;
    fence.check()?;
    let cert = crate::identity::endpoint_issuance::issue(
        http,
        &state.controller_account_id,
        subject,
        &frozen,
        proof,
    )
    .await?;
    Ok(renewal.finish(cert, crate::clock::now_utc_millis())?)
}
