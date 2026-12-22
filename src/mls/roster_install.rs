//! Own-Station roster keys plus independent original signatures and RFC MLS.

pub(crate) async fn install_welcome_roster_from_service(
    api: &crate::transport::TransportClient,
    state: &crate::runtime::input::StateStoreHandle,
    group: &mut arkret_sdk::ArkretMlsGroup,
    accepted_commit: &arkret_wire::CommittedEventFullView,
    authority: &arkret_sdk::AccountId,
) -> Result<(), String> {
    install_roster_from_service(api, state, group, accepted_commit, authority, false)
        .await
        .map(|_| ())
}

pub(crate) async fn install_initial_welcome_roster_from_service(
    api: &crate::transport::TransportClient,
    state: &crate::runtime::input::StateStoreHandle,
    group: &mut arkret_sdk::ArkretMlsGroup,
    accepted_commit: &arkret_wire::CommittedEventFullView,
    authority: &arkret_sdk::AccountId,
) -> Result<Option<crate::mls::roster_history::RosterHistoryTask>, String> {
    let transition = garth::mls::accepted_artifact::accepted_mls_transition(accepted_commit)?;
    let initial = matches!(&transition.effective_scope, arkret_sdk::ScopeRef::Realm { realm_id } if state.read(|store| !store.is_known_sidecar(realm_id.as_str()) && store.mls_checkpoint_for_scope(&transition.effective_scope).is_none() && !store.roster_history_tasks().iter().any(|task| task.scope() == &transition.effective_scope)));
    install_roster_from_service(api, state, group, accepted_commit, authority, initial).await
}

async fn install_roster_from_service(
    api: &crate::transport::TransportClient,
    state: &crate::runtime::input::StateStoreHandle,
    group: &mut arkret_sdk::ArkretMlsGroup,
    accepted_commit: &arkret_wire::CommittedEventFullView,
    authority: &arkret_sdk::AccountId,
    retain_initial_evidence: bool,
) -> Result<Option<crate::mls::roster_history::RosterHistoryTask>, String> {
    let transition = garth::mls::accepted_artifact::accepted_mls_transition(accepted_commit)?;
    let scope = &transition.effective_scope;

    let session = crate::transport::auth::AuthoringSessionFence::capture()
        .map_err(|error| error.to_string())?;
    state.read(|store| {
        if store.active_authority().as_ref() != Some(authority)
            || store.current_reset_required()
            || store.roster_history_frozen(scope, None)
        {
            return Err("MLS roster account current is unavailable".to_owned());
        }
        Ok(())
    })?;
    let http = api.sdk_http_client().map_err(|e| e.to_string())?;
    let source = crate::transport::own_station_results::client_for_http(&http)
        .await
        .map_err(|e| e.to_string())?;
    session
        .check_session_identity()
        .map_err(|e| e.to_string())?;
    if source.session().map_err(|e| e.to_string())?.account_id() != authority {
        return Err("roster belongs to another session".into());
    }
    let (genesis, history) = garth::roster_history::install_roster_bindings(
        &source,
        group,
        accepted_commit,
        retain_initial_evidence,
        async |claims| {
            session
                .check_session_identity()
                .map_err(|e| e.to_string())?;
            if !state.read(|store| {
                store.active_authority().as_ref() == Some(authority)
                    && !store.current_reset_required()
            }) {
                return Err("MLS roster account changed during material read".into());
            }
            if let Some((barrier, frozen)) =
                state.write(|store| store.observe_roster_claims(scope, claims))?
            {
                barrier.wait().await.map_err(|error| error.to_string())?;
                if frozen {
                    return Err("MLS group has conflicting verified roster claims".into());
                }
            }
            session
                .check_session_identity()
                .map_err(|error| error.to_string())?;
            Ok(())
        },
    )
    .await?;
    // An excluded endpoint must persist the removal, without deriving a key
    // for the epoch it can no longer read.
    if !group.is_active() {
        return Ok(None);
    }
    let context = crate::mls::content_roots::resolve_root_context(
        &api.sdk_http_client().map_err(|error| error.to_string())?,
        group,
        &genesis,
        &accepted_commit.event.event_id,
    )
    .await
    .map_err(|error| error.to_string())?;
    session
        .check_session_identity()
        .map_err(|error| error.to_string())?;
    let device = match group.local_endpoint_identity() {
        arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. } => device_id,
        _ => return Err("Inkson roster installation requires its own Human Device".into()),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    crate::mls::content_roots::retain_received_epoch_root(
        secure.as_ref(),
        authority,
        &device,
        group,
        &context,
    )
    .await
    .map_err(|error| error.to_string())?;
    session
        .check_session_identity()
        .map_err(|error| error.to_string())?;
    if !state.read(|store| {
        store.active_authority().as_ref() == Some(authority) && !store.current_reset_required()
    }) {
        return Err("MLS roster account changed during root retention".into());
    }
    Ok(history)
}
