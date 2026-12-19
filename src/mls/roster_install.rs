//! Own-Station roster keys plus independent original signatures and RFC MLS.

pub(crate) async fn install_welcome_roster_from_service(
    api: &crate::transport::TransportClient,
    state: &crate::runtime::input::StateStoreHandle,
    group: &mut arkret_sdk::ArkretMlsGroup,
    accepted_commit: &arkret_wire::CommittedEventFullView,
    authority: &arkret_sdk::AccountId,
) -> Result<(), String> {
    let transition = garth::mls::accepted_artifact::accepted_mls_transition(accepted_commit)?;
    let scope = &transition.effective_scope;

    let session = crate::transport::auth::AuthoringSessionFence::capture()
        .map_err(|error| error.to_string())?;
    state.read(|store| {
        if store.active_authority().as_ref() != Some(authority) || store.current_reset_required() {
            return Err("MLS roster account current is unavailable".to_owned());
        }
        Ok(())
    })?;
    if accepted_commit.event.kind != arkret_sdk::EventKind::MlsCommit
        || &accepted_commit.commit.stream_ref.scope_ref() != scope
        || group.epoch() != transition.next_epoch
        || group.group_id() != transition.mls_group_id
    {
        return Err("MLS roster target differs from accepted Commit/Welcome".into());
    }
    let request = arkret_sdk::MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: scope.clone(),
        target_commit_event_ref: accepted_commit.event.event_id.clone(),
        target_epoch: transition.next_epoch,
        caller_actor_id: arkret_sdk::ActorId::account(authority.clone()),
        cursor: None,
    };
    let pages = crate::transport::EndpointClients::new(api.clone())
        .mls()
        .unverified_member_roster_authority_pages(&request)
        .await
        .map_err(|error| error.to_string())?;
    let verified = arkret_sdk::VerifiedMlsMemberRoster::verify(&pages, &request)
        .map_err(|error| error.to_string())?;
    let peer = verified.peer_request().clone();
    session
        .check_session_identity()
        .map_err(|error| error.to_string())?;
    let material_request =
        arkret_sdk::mls_roster_genesis_material_request(&peer, &pages[0].roster.manifest);
    let material = api
        .http()
        .self_mls_group_state_material(&material_request)
        .await
        .map_err(|error| error.to_string())?;
    let mut recovery_material = std::collections::BTreeMap::new();
    for record in pages.iter().flat_map(|page| page.roster.records.iter()) {
        let arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Recovery {
            commit_event,
            ..
        } = record
        else {
            continue;
        };
        let request = arkret_sdk::mls_roster_recovery_material_request(record, &peer)
            .map_err(|error| error.to_string())?;
        let material = api
            .http()
            .self_mls_group_state_material(&request)
            .await
            .map_err(|error| error.to_string())?;
        session
            .check_session_identity()
            .map_err(|error| error.to_string())?;
        if recovery_material
            .insert(commit_event.event_id.clone(), material)
            .is_some()
        {
            return Err("MLS recovery roster repeats a public base".into());
        }
    }
    session
        .check_session_identity()
        .map_err(|error| error.to_string())?;
    if !state.read(|store| {
        store.active_authority().as_ref() == Some(authority) && !store.current_reset_required()
    }) {
        return Err("MLS roster account changed during material read".into());
    }
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    garth::endpoint_auth::check_roster_prefixes(&pages, |owner| {
        garth::endpoint_auth::retained_pins(store.as_ref(), owner)
    })
    .map_err(|error| error.to_string())?;
    arkret_sdk::install_verified_member_roster_bindings(
        group,
        verified,
        &material,
        &recovery_material,
    )?;
    // An excluded endpoint must persist the removal, without deriving a key
    // for the epoch it can no longer read.
    if !group.is_active() {
        return Ok(());
    }
    let context = crate::mls::content_roots::resolve_root_context(
        &api.sdk_http_client().map_err(|error| error.to_string())?,
        group,
        &peer.genesis_event_ref,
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
    Ok(())
}
