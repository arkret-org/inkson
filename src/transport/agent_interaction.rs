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
    api: &crate::transport::TransportClient,
    http: &arkret_sdk::http_client::Client,
    selection: &crate::sidecar::PersonalSidecarEnrollment,
    state_store: crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let request_epoch = crate::identity::device_directory::session_cache_epoch();
    let actor = arkret_sdk::ActorId::account(selection.owner.clone());
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: selection.sidecar.clone(),
    };
    let view = garth::sidecar_query::get(
        http,
        &selection.owner,
        &selection.sidecar,
        Some(&selection.project),
    )
    .await?;
    fence.check()?;
    anyhow::ensure!(
        view.sidecar.state == arkret_sdk::SidecarState::Active
            && view.effective_endpoints == selection.effective_endpoints
            && view.mls_context == selection.mls_context,
        "Private recipients or protection changed. Review the current list."
    );
    let submitter = crate::app::runtime_adapter::event_submitter(http.clone())
        .with_authority(selection.owner.clone())
        .with_state_store(state_store.clone());
    let mut intents = Vec::new();
    for (grant, prior) in selection.permissions.iter().zip(&selection.original) {
        if grant == prior && grant.expected_commit_id.is_some() {
            continue;
        }
        grant.validate()?;
        anyhow::ensure!(
            view.current_permissions
                .iter()
                .flatten()
                .any(|a| a.agent_account_id == grant.agent_account_id
                    && a.controller_join_event_id == grant.controller_join_event_id
                    && a.agent_join_event_id == grant.agent_join_event_id
                    && a.admission_generation == grant.admission_generation),
            "Private membership changed. Review permissions again."
        );
        let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::SidecarPermissionSet,
        >(scope.clone(), actor.clone(), grant.clone())
        .build_sdk_event("inkson")?;
        intents.push(operation.into_intent());
    }
    if intents.is_empty() && !selection.needs_confirmation {
        return Ok(view);
    }
    let signed = submitter
        .author_independent_events(intents)
        .await?
        .into_iter()
        .map(|e| e.into_event());
    let grants = signed.collect::<Vec<_>>();
    fence.check()?;
    let mut requests = Vec::new();
    let mut targets = Vec::new();
    let device = arkret_sdk::DeviceId::new(
        fence
            .signer
            .device_id()
            .ok_or_else(|| anyhow::anyhow!("Missing device"))?
            .to_owned(),
    )?;
    if selection.needs_confirmation {
        let context = &view.mls_context;
        let authorization = crate::mls::admission::current_requester_device_authorize_event_id(
            http,
            device.as_str(),
        )
        .await
        .map_err(anyhow::Error::msg)?;
        for recipient in view
            .current_permissions
            .iter()
            .flatten()
            .filter(|p| selection.agents.contains(&p.agent_account_id))
        {
            let agent = &recipient.agent_account_id;
            if view.effective_endpoints.iter().any(|row| {
                &row.agent_account_id == agent
                    && row.admission_generation == recipient.admission_generation
            }) {
                continue;
            }
            let endpoint = garth::agent_runtime::current_owned_agent_endpoint(
                http,
                &arkret_sdk::ActorId::account(agent.clone()),
                &selection.owner,
                &garth::SystemClock,
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("Sidecar Agent is unavailable"))?;
            fence.check()?;
            let token = crate::mls_api_helpers::generate_mls_claim_request_token()?;
            let request = crate::mls_api_helpers::build_mls_keypackage_claim_request(
                agent.principal_id.as_str(),
                &scope,
                selection.owner.principal_id.as_str(),
                device.as_str(),
                &authorization,
                selection.owner.station_id.as_str(),
                agent.station_id.as_str(),
                &token,
                None,
                context.mls_group_id.as_str(),
                Some(&endpoint),
                None,
                None,
            )?;
            let request =
                crate::mls::private_admission::freeze_sidecar_claim(request, &view).await?;
            targets.push((
                agent.clone(),
                endpoint,
                request.claim_request_token.to_string(),
            ));
            requests.push(request);
        }
    }
    fence.check()?;
    let (accepted, claims) = submit_sidecar_update(
        http,
        &submitter,
        arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            claim_confirmed_agent_keypackages: (!requests.is_empty()).then_some(true),
            confirmed_agent_claim_requests: (!requests.is_empty()).then(|| requests.clone()),
            realm_id: Some(selection.sidecar.clone()),
            permission_set_events: (!grants.is_empty()).then_some(grants),
            ..Default::default()
        },
    )
    .await?;
    fence.check()?;
    anyhow::ensure!(
        accepted.mls_context.genesis_event_ref == selection.mls_context.genesis_event_ref,
        "Review the changed private audience before sending"
    );
    let clients = crate::transport::EndpointClients::from_http(http.clone());
    let mut inline = Vec::new();
    for ((agent, endpoint, token), (request, outcome)) in
        targets.into_iter().zip(requests.into_iter().zip(claims))
    {
        let outcome = clients.mls().verify_claim(request, outcome).await?;
        inline.push(crate::mls::sidecar_bootstrap::ConfirmedAgentClaim {
            agent,
            endpoint,
            token,
            outcome,
        });
    }
    fence.check()?;
    // A concurrent commit can invalidate snapshot issuance after ensure or
    // Add already succeeded. Retry only the signed read, never the mutation.
    let session = fence.clone();
    let guard: std::rc::Rc<dyn Fn() -> anyhow::Result<()>> =
        std::rc::Rc::new(move || session.check());
    let refresh = || async {
        crate::mls::sidecar_bootstrap::retry_sidecar_preparation(
            &guard,
            || async {
                crate::mls::sidecar_bootstrap::sidecar_snapshot_read(
                    crate::realm_events_engine::refresh_sidecar_history(
                        http,
                        &selection.owner,
                        request_epoch,
                        &selection.sidecar,
                        state_store.clone(),
                        || fence.check().is_ok(),
                    )
                    .await
                    .map_err(anyhow::Error::from),
                )
            },
            || crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(2)),
        )
        .await
    };
    refresh().await?;
    fence.check()?;
    if selection.needs_confirmation {
        let ready = crate::mls::sidecar_bootstrap::reconcile_sidecar_mls_with_guard(
            api,
            &state_store,
            &selection.owner,
            &device,
            &accepted,
            &inline,
            guard.clone(),
        )
        .await?;
        fence.check()?;
        anyhow::ensure!(
            ready.mls_context.genesis_event_ref == selection.mls_context.genesis_event_ref
                && ready.current_permissions == accepted.current_permissions,
            "Review the changed private audience before sending"
        );
        // Install the verified post-Add history before the composer checks
        // the encrypted send gate for the retained draft.
        refresh().await?;
        fence.check()?;
        return Ok(ready);
    }
    Ok(*accepted)
}

pub(crate) async fn submit_sidecar_update(
    http: &arkret_sdk::http_client::Client,
    submitter: &crate::event_submit::EventSubmitter,
    body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody,
) -> anyhow::Result<(
    Box<arkret_sdk::SidecarView>,
    Vec<arkret_sdk::KeyPackagesClaimResponseBody>,
)> {
    use arkret_models_collaboration::sidecar_operations::{
        SidecarEnsureJournalEntry, SidecarEnsureResponseBody,
    };
    let verified = submitter.verify_publication(SidecarEnsureJournalEntry {
        idempotency_key: arkret_sdk::IdempotencyKey::new(crate::operation::uuid_v7())
            .map_err(anyhow::Error::msg)?,
        body,
    })?;
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    match garth::sidecar_founding::update(http, &verified, || fence.check().is_ok()).await? {
        SidecarEnsureResponseBody::Committed {
            sidecar_view,
            claimed_agent_keypackages,
            ..
        }
        | SidecarEnsureResponseBody::Duplicate {
            sidecar_view,
            claimed_agent_keypackages,
            ..
        } => Ok((sidecar_view, claimed_agent_keypackages)),
        SidecarEnsureResponseBody::Existing { .. } => {
            anyhow::bail!("Private changes were not committed")
        }
    }
}
