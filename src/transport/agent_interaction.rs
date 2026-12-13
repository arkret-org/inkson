//! Agent mode reads consume the original exact cut through the accepted own Station.
use arkret_sdk::exact_current_state::{ExactCurrentState, ExactCurrentStateReadResponseBody};
use arkret_sdk::{
    AccountId, AgentInteractionCurrentValue, AgentInteractionMode, AgentInteractionSetPayload,
    CurrentRevision, RealmId,
};

pub(crate) async fn read(
    http: &arkret_sdk::http_client::Client,
    realm: &RealmId,
    agent: &AccountId,
) -> anyhow::Result<(
    AgentInteractionMode,
    Option<CurrentRevision>,
    Option<AccountId>,
)> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let response =
        garth::own_station_results::read_own_station_agent_interaction(&client, realm, agent)
            .await?;
    mode_from_current(response.into_value()?)
}

pub(crate) fn mode_from_current(
    current: ExactCurrentStateReadResponseBody,
) -> anyhow::Result<(
    AgentInteractionMode,
    Option<CurrentRevision>,
    Option<AccountId>,
)> {
    match current {
        ExactCurrentStateReadResponseBody::NeverWritten { .. } => {
            Ok((AgentInteractionMode::Private, None, None))
        }
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::AgentInteraction(entry),
            ..
        } => Ok((
            entry.value.interaction_mode,
            Some(entry.revision),
            Some(entry.value.controller_account_id),
        )),
        _ => anyhow::bail!("Agent mode read returned another current family"),
    }
}

pub(crate) async fn write(
    http: &arkret_sdk::http_client::Client,
    realm: RealmId,
    agent: AccountId,
    controller: AccountId,
    mode: AgentInteractionMode,
) -> anyhow::Result<AgentInteractionCurrentValue> {
    let (_, revision, owner) = read(http, &realm, &agent).await?;
    anyhow::ensure!(
        owner.as_ref().is_none_or(|owner| owner == &controller),
        "Agent mode controller differs from current binding"
    );
    let payload = AgentInteractionSetPayload {
        agent_account_id: agent.clone(),
        controller_account_id: controller.clone(),
        interaction_mode: mode,
        expected_commit_id: revision.map(|revision| revision.commit_id),
    };
    let operation = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::AgentInteractionSet,
    >(realm.as_str(), controller.principal_id.as_str(), payload)
    .build_sdk_event("inkson")?;
    anyhow::ensure!(
        operation.actor_id().as_account_id() == Some(&controller),
        "Agent mode producer changed account"
    );
    let accepted = crate::app::runtime_adapter::event_submitter(http.clone())
        .submit_sdk_event(&operation)
        .await?;
    anyhow::ensure!(
        accepted.is_committed(),
        "Agent mode submission was not committed"
    );
    let (actual, revision, owner) = read(http, &realm, &agent).await?;
    let commit = accepted
        .commit
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Agent mode submission omits Commit"))?;
    anyhow::ensure!(
        actual == mode
            && owner.as_ref() == Some(&controller)
            && revision
                .as_ref()
                .is_some_and(|r| r.commit_id == commit.commit_id
                    && r.stream_position == commit.stream_position),
        "Agent mode changed before confirmation"
    );
    Ok(AgentInteractionCurrentValue {
        controller_account_id: controller,
        interaction_mode: actual,
    })
}

/// Recheck selected shared Agent targets before uploads or encryption.
pub(crate) async fn require_public_targets(
    base: &str,
    credential: String,
    realm: &str,
    agents: Vec<AccountId>,
) -> anyhow::Result<()> {
    if agents.is_empty() {
        return Ok(());
    }
    let realm = RealmId::new(realm.to_owned())?;
    crate::transport::auth::with_authed_sdk_client(base, credential, |http| async move {
        for agent in agents {
            let (mode, ..) = read(&http, &realm, &agent).await?;
            anyhow::ensure!(
                mode == AgentInteractionMode::Public,
                "Agent mode changed; keep the draft and compose a new private request"
            );
        }
        Ok(())
    })
    .await
    .map_err(|error| anyhow::anyhow!(error.display()))
}

/// This is invoked only by the explicit per-Sidecar recipient action.
pub(crate) async fn save_private_access(
    http: &arkret_sdk::http_client::Client,
    selection: &crate::sidecar::PersonalSidecarEnrollment,
    state_store: crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<()> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let request_epoch = crate::identity::device_directory::session_cache_epoch();
    let actor = arkret_sdk::ActorId::account(selection.owner.clone());
    let scope = arkret_sdk::ScopeRef::Sidecar {
        sidecar_id: selection.sidecar.clone(),
    };
    let view = http.sidecar_get(&selection.sidecar).await?;
    view.validate()?;
    fence.check()?;
    anyhow::ensure!(
        view.sidecar.state == arkret_sdk::SidecarState::Active
            && view.sidecar.controller_account_id == selection.owner
            && view.sidecar.id == selection.sidecar
            && view.sidecar.source_realm_id.as_str() == selection.project
            && view.participant_authority == selection.audience.participant_authority
            && view.sidecar.encryption_mode == selection.audience.encryption_mode
            && view.mls_context.as_ref().map(|c| &c.genesis_event_ref)
                == selection.audience.genesis_event_ref.as_ref(),
        "Private recipients or protection changed. Review the current list."
    );
    let submitter = crate::app::runtime_adapter::event_submitter(http.clone())
        .with_authority(selection.owner.clone())
        .with_state_store(state_store.clone());
    if selection.needs_confirmation {
        let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::SidecarAudienceConfirm,
        >(scope.clone(), actor.clone(), selection.audience.clone())
        .build_sdk_event("inkson")?;
        anyhow::ensure!(
            submitter.submit_sdk_event(&operation).await?.is_committed(),
            "Private audience was not accepted"
        );
    }
    for (grant, prior) in selection.permissions.iter().zip(&selection.original) {
        if grant == prior {
            continue;
        }
        grant.validate()?;
        let latest = http.sidecar_get(&selection.sidecar).await?;
        latest.validate()?;
        fence.check()?;
        anyhow::ensure!(
            latest.sidecar.id == view.sidecar.id
                && latest.sidecar.state == view.sidecar.state
                && latest.sidecar.encryption_mode == view.sidecar.encryption_mode
                && latest.participant_authority == view.participant_authority
                && latest.mls_context.as_ref().map(|c| &c.genesis_event_ref)
                    == selection.audience.genesis_event_ref.as_ref()
                && latest
                    .participant_authority
                    .controller_join_event_ref
                    .as_ref()
                    == Some(&grant.controller_join_event_id)
                && latest
                    .participant_authority
                    .agents()
                    .iter()
                    .any(|a| a.agent_account_id == grant.agent_account_id
                        && a.agent_join_event_ref == grant.agent_join_event_id
                        && a.admission_generation == grant.admission_generation),
            "Private membership changed. Review permissions again."
        );
        let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::SidecarPermissionSet,
        >(scope.clone(), actor.clone(), grant.clone())
        .build_sdk_event("inkson")?;
        anyhow::ensure!(
            submitter.submit_sdk_event(&operation).await?.is_committed(),
            "Private permission changed"
        );
    }
    crate::realm_events_engine::refresh_sidecar_history(
        http,
        &selection.owner,
        request_epoch,
        &selection.sidecar,
        state_store,
        || fence.check().is_ok(),
    )
    .await?;
    fence.check()?;
    Ok(())
}
