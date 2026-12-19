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
    request_installation: bool,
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
    if accepted_commit.event.kind != arkret_sdk::EventKind::MlsCommit
        || &accepted_commit.commit.stream_ref.scope_ref() != scope
        || group.epoch() != transition.next_epoch
        || group.group_id() != transition.mls_group_id
    {
        return Err("MLS roster target differs from accepted Commit/Welcome".into());
    }
    let mut request = arkret_sdk::MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: scope.clone(),
        target_commit_event_ref: accepted_commit.event.event_id.clone(),
        target_epoch: transition.next_epoch,
        caller_actor_id: arkret_sdk::ActorId::account(authority.clone()),
        cursor: None,
    };
    let endpoints = crate::transport::EndpointClients::new(api.clone());
    let mut installation_pages = None;
    if request_installation {
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).map_err(|error| error.to_string())?;
        request.installation_nonce = Some(arkret_canonical::base64url_encode(nonce));
        match endpoints
            .mls()
            .unverified_member_roster_authority_pages(&request)
            .await
        {
            Ok(pages) => {
                arkret_sdk::VerifiedMlsMemberRoster::verify(&pages, &request)
                    .map_err(|e| e.to_string())?;
                crate::mls::roster_history::verify_roster_pins(&pages)?;
                // A private leaf allocation has its own unrevealed preimage.
                // Only enter the two-phase path when every foreground source
                // can be independently checked without that extra material.
                let needs_private_allocation = pages.iter().flat_map(|page| &page.roster.records).any(|record| matches!(record, arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Add { claim_attestation, .. } if claim_attestation.leaf_allocation_digest.is_some()));
                if !needs_private_allocation {
                    // Establish that the original MLS Genesis is itself within
                    // this member's readable history. A later Realm join floor
                    // can still precede an MLS group that activated afterwards.
                    let http = api.sdk_http_client().map_err(|e| e.to_string())?;
                    let source = crate::transport::own_station_results::client_for_http(&http)
                        .await
                        .map_err(|e| e.to_string())?;
                    let manifest = &pages[0].roster.manifest;
                    match garth::own_station_results::read_window_dependency_by_event_id(
                        &source,
                        &manifest.genesis_event_ref,
                    )
                    .await
                    {
                        Ok(original) => {
                            if let Ok(full) = original.full() {
                                if full.event.event_id != manifest.genesis_event_ref
                                    || full.event.kind != arkret_sdk::EventKind::MlsGenesis
                                    || full.event.scope_ref != *scope
                                {
                                    return Err(
                                        "MLS installation supplied another Genesis original".into(),
                                    );
                                }
                                if verify_installation_add_origins(api, &source, &request, &pages)
                                    .await
                                    .map_err(|error| error.to_string())?
                                {
                                    installation_pages = Some(pages);
                                }
                            }
                        }
                        Err(garth::Error::Api {
                            status: 403 | 404 | 503,
                            ..
                        }) => {}
                        Err(error) => return Err(error.to_string()),
                    }
                }
            }
            Err(error)
                if error
                    .downcast_ref::<arkret_sdk::http_client::Error>()
                    .is_some_and(|error| {
                        matches!(
                            error,
                            arkret_sdk::http_client::Error::Api {
                                status: 501 | 503,
                                ..
                            }
                        )
                    }) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let pages = match installation_pages {
        Some(pages) => pages,
        None => {
            request.installation_nonce = None;
            endpoints
                .mls()
                .unverified_member_roster_authority_pages(&request)
                .await
                .map_err(|error| error.to_string())?
        }
    };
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
    crate::mls::roster_history::verify_roster_pins(&pages)?;
    let claims = crate::mls::roster_history::RosterHistoryTask::claim_index(&pages)?;
    if let Some((barrier, frozen)) =
        state.write(|store| store.observe_roster_claims(scope, &claims))?
    {
        barrier.wait().await.map_err(|error| error.to_string())?;
        if frozen {
            return Err("MLS group has conflicting verified roster claims".into());
        }
    }
    session
        .check_session_identity()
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
        return Ok(None);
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
    if request.installation_nonce.is_some() {
        return crate::mls::roster_history::RosterHistoryTask::new(
            authority.clone(),
            device,
            request,
            pages,
            accepted_commit.clone(),
        )
        .map(Some);
    }
    Ok(None)
}

/// Verify each selected Add against its own native accepted public Commit.
/// The excerpt alone cannot distinguish an Add's claimed ordinal from a
/// different occurrence of the same KeyPackage in a later Commit.
async fn verify_installation_add_origins(
    api: &crate::transport::TransportClient,
    source: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    selector: &arkret_sdk::MlsMemberRosterAuthorityReadRequestBody,
    pages: &[arkret_sdk::MlsSelfRosterAuthorityReadResponseBody],
) -> anyhow::Result<bool> {
    use anyhow::{Context as _, ensure};
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
    use arkret_sdk::{EventKind, MlsPublicGroupTracker, MlsPublicHandshakeTransition};

    let mut records = std::collections::BTreeMap::<_, Vec<_>>::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
        if let MlsRosterRecord::Add {
            commit_event_ref, ..
        } = record
        {
            records.entry(commit_event_ref).or_default().push(record);
        }
    }
    for (id, records) in records {
        let read = match garth::own_station_results::read_window_dependency_by_event_id(source, id)
            .await
        {
            Ok(read) => read,
            Err(garth::Error::Api {
                status: 403 | 404 | 503,
                ..
            }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Ok(original) = read.full() else {
            return Ok(false);
        };
        let transition = garth::mls::accepted_artifact::accepted_mls_transition(original)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            original.event.event_id == *id
                && transition.effective_scope == selector.effective_scope,
            "installation Add source differs from its native accepted Commit"
        );
        let payload = original.event.as_mls_commit()?;
        let base_id = payload.base_group_state_ref();
        let read =
            match garth::own_station_results::read_window_dependency_by_event_id(source, base_id)
                .await
            {
                Ok(read) => read,
                Err(garth::Error::Api {
                    status: 403 | 404 | 503,
                    ..
                }) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
        let Ok(base) = read.full() else {
            return Ok(false);
        };
        let base_transition = garth::mls::accepted_artifact::accepted_mls_transition(base)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            base.event.event_id == *base_id
                && base_transition.effective_scope == selector.effective_scope
                && base_transition.next_epoch == transition.previous_epoch,
            "installation Add does not extend its accepted base"
        );
        let (group_info_ref, ratchet_tree_ref) = match base.event.kind {
            EventKind::MlsGenesis => {
                let payload = base.event.as_mls_genesis()?;
                (payload.group_info_ref, payload.ratchet_tree_ref)
            }
            EventKind::MlsCommit => {
                let payload = base.event.as_mls_commit()?;
                (
                    payload.group_info_ref().clone(),
                    payload.ratchet_tree_ref().clone(),
                )
            }
            _ => anyhow::bail!("installation Add base is not an MLS state"),
        };
        let request = arkret_sdk::MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: selector.effective_scope.clone(),
            epoch: transition.previous_epoch,
            group_state_event_id: base_id.clone(),
            caller_actor_id: selector.caller_actor_id.clone(),
            target_commit_event_ref: selector.target_commit_event_ref.clone(),
            target_epoch: selector.target_epoch,
            group_info_ref,
            ratchet_tree_ref,
            max_response_bytes: None,
        };
        let material = match api.http().self_mls_group_state_material(&request).await {
            Ok(value) => value,
            Err(arkret_sdk::http_client::Error::Api {
                status: 403 | 404 | 503,
                ..
            }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let material = material.validate_for_request(&request.as_peer_request())?;
        let mut tracker = MlsPublicGroupTracker::from_accepted_external(
            &material.group_info_bytes,
            &material.ratchet_tree_bytes,
            transition.mls_group_id.as_str(),
            transition.previous_epoch,
        )?;
        let bytes = arkret_canonical::base64url_decode(payload.commit_base64url())?;
        let MlsPublicHandshakeTransition::Commit {
            consumed_proposals,
            sender_leaf,
            referenced_proposal_refs,
            epoch,
            ..
        } = tracker.process_public_handshake(&bytes)?
        else {
            anyhow::bail!("installation Add source is not an RFC member Commit");
        };
        let sender = sender_leaf.context("installation Add has no verified member signer")?;
        ensure!(
            &sender.actor_id == original.event.actual_signer()
                && epoch == transition.next_epoch
                && referenced_proposal_refs.is_empty()
                && &tracker.governance_binding()? == payload.governance_binding()
                && payload
                    .ratchet_tree_ref()
                    .matches_bytes(&tracker.ratchet_tree_bytes()?),
            "installation Add differs from its signed accepted public transition"
        );
        for record in records {
            let MlsRosterRecord::Add {
                consumed_proposal_ordinal,
                sender_actor_id,
                proposal_wire_base64url,
                claim_attestation,
                committed_at,
                commit_stream_position,
                epoch: record_epoch,
                ..
            } = record
            else {
                unreachable!()
            };
            let proposal = consumed_proposals
                .iter()
                .find(|p| p.ordinal == *consumed_proposal_ordinal && p.proposal_type == 1)
                .context("installation Add ordinal was not consumed by its accepted Commit")?;
            let after = proposal
                .target_after
                .as_ref()
                .context("installation Add has no occupied target")?;
            ensure!(
                sender.actor_id == *sender_actor_id
                    && proposal.sender_leaf.actor_id == *sender_actor_id
                    && after.actor_id == claim_attestation.actor_id
                    && after.signature_key == claim_attestation.leaf_signature_key_base64url
                    && after.endpoint_auth_bundle_id == claim_attestation.endpoint_auth_bundle_id
                    && arkret_canonical::base64url_encode(&proposal.proposal_wire)
                        == proposal_wire_base64url.as_str()
                    && original.commit.committed_at == *committed_at
                    && original.commit.stream_position == *commit_stream_position
                    && *record_epoch == epoch,
                "installation Add record does not match its original RFC proposal"
            );
        }
        source.check_session()?;
    }
    Ok(true)
}
