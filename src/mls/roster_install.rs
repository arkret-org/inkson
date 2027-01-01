//! Own-Station roster keys plus independent original signatures and RFC MLS.

/// A Call retains its live checkpoint and authorized segment keys only.
/// Chat epoch roots belong to the Realm's separate recovery inventory.
pub(crate) fn retains_chat_root(scope: &arkret_sdk::ScopeRef) -> bool {
    matches!(scope, arkret_sdk::ScopeRef::Realm { .. })
}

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
    let check_current = || {
        state.read(|store| {
            if store.active_authority().as_ref() != Some(authority)
                || store.current_reset_required()
                || store.roster_history_frozen(scope, None)
            {
                return Err("MLS roster account current is unavailable".to_owned());
            }
            Ok(())
        })
    };
    check_current()?;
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
    let genesis = garth::roster_history::install_roster_bindings(
        &source,
        group,
        accepted_commit,
        async || {
            session
                .check_session_identity()
                .map_err(|e| e.to_string())?;
            let barrier = state.write(|store| {
                store.record_roster_conflict(authority, scope, transition.next_epoch)
            })?;
            barrier.wait().await.map_err(|e| e.to_string())
        },
    )
    .await?;
    // Removed endpoints and temporary Call groups skip chat root retention.
    // The account and reset fences still apply after the roster reads.
    if !group.is_active() || !retains_chat_root(scope) {
        session
            .check_session_identity()
            .map_err(|error| error.to_string())?;
        return check_current();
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
    check_current()
}

#[test]
fn call_epoch_is_never_a_parent_chat_root() {
    let event =
        |seed| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32]);
    let parent = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&event(63)),
    };
    let call = arkret_sdk::ScopeRef::call(
        parent.clone(),
        arkret_wire::CallId::from_event_id(&event(64)),
    )
    .unwrap();
    assert!(retains_chat_root(&parent));
    assert!(!retains_chat_root(&call));
}
