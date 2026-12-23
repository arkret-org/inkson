//! Network commands for the Agent settings panel.
//!
//! Every write the panel can issue lives here as one named method on
//! [`AgentAdminController`], the bundle of Signals those writes fold their
//! outcome back into. The rsx above keeps the synchronous half of each click —
//! read the form, refuse a second in-flight key action, set the in-progress
//! phase — and hands the command a value; it no longer carries a hundred-line
//! `async move` block inside an `onclick`.

use super::*;

pub(super) enum RuntimeAuthorization {
    Claim(Box<garth::agent_runtime::ReviewedRuntimeKey>),
    Reconfirm(String),
}

type RuntimeProvision = (
    arkret_sdk::StationConnectionBinding,
    arkret_sdk::AgentProvisionComplete,
);

async fn trusted_runtime_target(
    base: &str,
    receipt: Option<&arkret_sdk::AgentProvisionComplete>,
) -> Option<RuntimeProvision> {
    let receipt = receipt?;
    let station = crate::station_connection::load_accepted(base).await.ok()?;
    Some((station, receipt.clone()))
}

async fn submit_lifecycle_event(
    submitter: &crate::event_submit::EventSubmitter,
    operation: &crate::operation::LocalOperation,
    check: impl Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    check()?;
    let draft = submitter.author_for_direct_submission(operation).await?;
    check()?;
    let submission = submitter
        .prepare_initial_submissions(std::slice::from_ref(&draft))
        .await?
        .pop()
        .ok_or_else(|| anyhow::anyhow!("Agent lifecycle submission is missing"))?;
    let publication = submitter.verify_publication(submission)?;
    check()?;
    let outcome = submitter.http().submit_event(&publication).await?;
    crate::ephemeral::ensure_authority_accepted(outcome)?;
    Ok(())
}

async fn submit_agent_key_authorize_event(
    submitter: &crate::event_submit::EventSubmitter,
    operation: &crate::operation::LocalOperation,
    claim: Option<arkret_wire::AgentRuntimeKeyClaim>,
) -> anyhow::Result<arkret_sdk::EventId> {
    let progress = match claim {
        Some(claim) => {
            submitter
                .submit_runtime_authorization(operation, claim)
                .await?
        }
        None => submitter.submit_sdk_event(operation).await?,
    };
    let commit = progress
        .commit
        .ok_or_else(|| anyhow::anyhow!("Agent authorization has no covering commit"))?;
    anyhow::ensure!(
        commit.event_ref.as_str() == progress.event_id,
        "Agent authorization commit differs"
    );
    Ok(commit.event_ref)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AgentListPhase {
    Loading,
    Ready,
    Failed,
    SignInRequired,
}

/// Signals the Agent settings writes fold their outcome back into.
#[derive(Clone)]
pub(super) struct AgentAdminController {
    pub(super) context: Rc<InksonContext>,
    pub(super) owner: glory::ui::WeakScope,
    pub(super) agents: Cage<Vec<AgentView>>,
    pub(super) list_status: Cage<String>,
    pub(super) list_phase: Cage<AgentListPhase>,
    pub(super) last_op_status: Cage<String>,
    pub(super) runtime_target: Cage<Option<RuntimeProvision>>,
    /// Guards against an out-of-order directory response overwriting a newer
    /// one: every refresh claims the next epoch and drops its own result once
    /// the epoch has moved on.
    pub(super) refresh_epoch: Cage<u64>,
    /// Invalidates older detail reads when a newer read or accepted key
    /// operation owns the row. A directory refresh may invalidate old details.
    pub(super) detail_refresh_epoch: Cage<u64>,
    pub(super) selected_agent_id: Cage<String>,
    pub(super) create_mode: Cage<bool>,
    pub(super) new_agent_avatar_blob_ref: Cage<String>,
    /// A provision ceremony allocates several immutable identities and commit
    /// coordinates. A second click must not start a competing ceremony against
    /// the same Controller PCR authoring slot.
    pub(super) provision_in_flight: Cage<bool>,
    pub(super) provision_operation_id: Cage<Option<arkret_sdk::LocalOperationId>>,
    pub(super) deactivate_dialog_open: Cage<bool>,
    pub(super) deactivate_confirm: Cage<String>,
    pub(super) key_auth_state: Cage<RuntimeKeyOpState>,
    /// Bumped so the Contacts sidebar re-pulls `agent_page`.
    pub(super) owned_agents_rev: Cage<u64>,
    pub(super) state_store: SharedStateStore,
}

struct ProvisionInFlightReset(Cage<bool>);

impl Drop for ProvisionInFlightReset {
    fn drop(&mut self) {
        let _ = self.0.try_revise(|value| *value = false);
    }
}

/// The create-form values a provision run needs. They are read from the form
/// once, at click time, so a later edit cannot change the request mid-flight.
pub(super) struct ProvisionAgentRequest {
    pub(super) controller_principal_id: arkret_sdk::DidCoreId,
    pub(super) slug: String,
    pub(super) avatar_blob_ref: String,
    pub(super) content_presets: Vec<AgentGrantPreset>,
    pub(super) service_scopes: Vec<AgentServiceScopePreset>,
}

async fn fetch_agent_details(
    base: &str,
    api_token: &str,
    controller: &arkret_sdk::AccountId,
    id: &str,
) -> Result<AgentView, crate::transport::auth::ApiCallError> {
    let id = id.to_owned();
    let controller = controller.clone();
    with_authed_sdk_client(base, api_token.to_owned(), move |http| async move {
        Ok(garth::agent_runtime::controller_view(&http, &controller, &id).await?)
    })
    .await
}

/// Notify the Contacts sidebar that this account's owned-agent set changed, so
/// it re-pulls `agent_page`. Signal-based (not `SessionContext::get()`) because
/// callers bump from inside spawned futures, where hooks must not run; the
/// `Cage<u64>` is captured during render and moved in.
fn bump_owned_agents_rev(owned_agents_rev: Cage<u64>) {
    let next = owned_agents_rev.get_untracked().saturating_add(1);
    owned_agents_rev.revise(|value| {
        *value = next;
    });
}

mod reconcile_completed_provision;
mod refresh_agents;
