use super::*;

/// Install this device's accepted `ak.mls.genesis` or staged `ak.mls.commit`.
///
/// `authority_hints` carry the checked KeyPackage claim evidence for every leaf
/// this transition newly occupies; a membership-changing commit without them
/// fails closed instead of attributing a leaf from credential bytes alone.
pub(crate) async fn install_accepted_transition(
    http: &arkret_sdk::http_client::Client,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    item: &CommittedEventFullView,
    authority_hints: &[MlsLeafAuthorityHint],
) -> Result<MlsInstallOutcome, String> {
    let session = crate::transport::auth::AuthoringSessionFence::capture().map_err(describe)?;
    if !session.belongs_to_account(authority)
        || session.signer.device_id() != Some(device_id.as_str())
    {
        return Err("accepted MLS transition belongs to another local session".into());
    }
    let _install = welcome_install_lock().lock().await;
    let transition = accepted_mls_transition(item)?;
    if item.event.kind == arkret_sdk::EventKind::MlsGenesis {
        let vault = crate::outbound_store::InksonOutboundStore::open(
            authority,
            crate::outbound_store::OutboundLane::Standard,
        )
        .map_err(|error| error.to_string())?;
        vault
            .check_creator_artifact_candidate(&item.event)
            .await
            .map_err(|error| error.to_string())?;
    }
    if state.read(|store| {
        transition.effective_scope.realm_id().is_some_and(|id| {
            store.realm_projection_has_retired_minimal_metadata_marker(id.as_str())
        })
    }) {
        return Err(
            "retired minimal-metadata Realm marker cannot install an MLS transition".to_owned(),
        );
    }
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let snapshot_secret =
        super::super::load_device_checkpoint_secret(secure_store.as_ref(), authority, device_id)
            .map_err(describe)?;
    let installed = state.read(|store| {
        store.mls_checkpoint_for_scope_and_group(
            &transition.effective_scope,
            transition.mls_group_id.as_str(),
        )
    });
    if let Some(installed) = installed.as_ref()
        && installed.epoch >= transition.next_epoch
        && installed.group_state_event_id.is_some()
    {
        return Ok(MlsInstallOutcome::AlreadyCurrent);
    }

    let group = match &transition.event().kind {
        arkret_sdk::EventKind::MlsGenesis => {
            // Genesis carries no MLS message: the creator already holds the
            // epoch-zero group it published, and a non-creator only ever joins
            // a group through a Welcome delivery.
            let staged = installed.ok_or_else(|| {
                "accepted MLS Genesis has no epoch-zero authoring state on this device".to_owned()
            })?;
            if staged.epoch != 0 {
                return Err("accepted MLS Genesis authoring state is not epoch zero".to_owned());
            }
            let group = crate::mls::persistence::restore_envelope(&staged, &snapshot_secret, 0)
                .map_err(describe)?;
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(serde_json::Value::Object(
                    item.event.payload.clone().into_iter().collect(),
                ))
                .map_err(|error| error.to_string())?;
            let (info, tree) = group.public_group_state_bytes().map_err(describe)?;
            if payload.group_info_ref.as_str()
                != format!(
                    "ak:blob:{}",
                    arkret_sdk::canonical::digest(
                        arkret_models_kernel::mls_group_state_material::material_digest_from_ref(&payload.group_info_ref).map_err(describe)?.digest_suite().map_err(describe)?,
                        &info
                    )
                )
                || payload.ratchet_tree_ref.as_str()
                    != format!(
                        "ak:blob:{}",
                        arkret_sdk::canonical::digest(
                            arkret_models_kernel::mls_group_state_material::material_digest_from_ref(&payload.ratchet_tree_ref).map_err(describe)?.digest_suite().map_err(describe)?,
                            &tree
                        )
                    )
            {
                return Err(
                    "accepted Genesis public material differs from local private state".into(),
                );
            }
            group
        }
        arkret_sdk::EventKind::MlsCommit => {
            let base = installed.ok_or_else(|| {
                "accepted MLS Commit has no installed base group on this device".to_owned()
            })?;
            if base.epoch != transition.previous_epoch {
                // The base epoch this Commit builds on is not installed yet, so
                // the transition stays pending rather than being applied out of
                // order.
                return Ok(MlsInstallOutcome::BaseEpochMissing);
            }
            let base_event_id = base.group_state_event_id.as_ref().ok_or_else(|| {
                "accepted MLS Commit base checkpoint has no accepted Event".to_owned()
            })?;
            let mut group =
                crate::mls::persistence::restore_envelope(&base, &snapshot_secret, base.epoch)
                    .map_err(describe)?;
            // The durable own pending Commit pins its historical GroupContext.
            // A moving current may already describe the accepted next epoch or
            // await stream catch-up; neither is the original authoring base.
            install_staged_outbound_commit(
                &mut group,
                item,
                base_event_id,
                authority,
                device_id,
                authority_hints,
            )?;
            group
        }
        other => {
            return Err(format!("MLS install received a {} Event", other.as_str()));
        }
    };
    if group.is_active() {
        let genesis = if item.event.kind == arkret_sdk::EventKind::MlsGenesis {
            item.event.event_id.clone()
        } else {
            state
                .read(|store| {
                    store
                        .current_mls_group_for_scope(&transition.effective_scope)
                        .filter(|current| current.effective_scope == transition.effective_scope)
                        .map(|current| current.genesis_event_ref)
                })
                .ok_or("accepted MLS transition has no confirmed Genesis")?
        };
        let context = crate::mls::content_roots::resolve_root_context(
            http,
            &group,
            &genesis,
            &item.event.event_id,
        )
        .await
        .map_err(describe)?;
        crate::mls::content_roots::retain_received_epoch_root(
            secure_store.as_ref(),
            authority,
            device_id,
            &group,
            &context,
        )
        .await
        .map_err(describe)?;
    }
    session.check_session_identity().map_err(describe)?;
    if !state.read(|store| {
        store.active_authority().as_ref() == Some(authority) && !store.current_reset_required()
    }) {
        return Err("MLS transition account changed during root retention".into());
    }
    persist_installed_group(
        state,
        &transition,
        &group,
        &snapshot_secret,
        transition.event().event_id.clone(),
    )
    .await
}

pub(super) fn welcome_install_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Complete a sender's exact accepted queue item after a runtime restart.
/// The staged provider checkpoint and its accepted base survive independently
/// of the moving Station current. Historical roster evidence restores leaf
/// attribution only after the exact own pending RFC Commit has been merged.
pub(crate) async fn install_recovered_outbound_commit(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    item: &CommittedEventFullView,
) -> Result<MlsInstallOutcome, String> {
    let _install = welcome_install_lock().lock().await;
    let transition = accepted_mls_transition(item)?;
    let base = state
        .read(|store| {
            store.mls_checkpoint_for_scope_and_group(
                &transition.effective_scope,
                transition.mls_group_id.as_str(),
            )
        })
        .ok_or_else(|| "recovered MLS Commit has no staged checkpoint".to_owned())?;
    if base.epoch >= transition.next_epoch && base.group_state_event_id.is_some() {
        return Ok(MlsInstallOutcome::AlreadyCurrent);
    }
    if base.epoch != transition.previous_epoch {
        return Ok(MlsInstallOutcome::BaseEpochMissing);
    }
    let base_ref = base
        .group_state_event_id
        .as_ref()
        .ok_or_else(|| "recovered MLS Commit has no accepted base Event".to_owned())?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        super::super::load_device_checkpoint_secret(secure_store.as_ref(), authority, device_id)
            .map_err(describe)?;
    let mut group =
        crate::mls::persistence::restore_envelope(&base, &secret, base.epoch).map_err(describe)?;
    group
        .install_recovered_own_commit(item, base_ref)
        .map_err(describe)?;
    crate::mls::roster_install::install_welcome_roster_from_service(
        api, state, &mut group, item, authority,
    )
    .await?;
    persist_installed_group(
        state,
        &transition,
        &group,
        &secret,
        item.event.event_id.clone(),
    )
    .await
}

/// Join this device's endpoint into a group from one accepted Welcome delivery.
///
/// The SDK verifies the delivery against the accepted Commit it names, so this
/// supplies the KeyPackage private identity state of the exact claim `claim`
/// names -- already read from this device's own Station and verified
/// (`verified_welcome_claim`). Historical leaf authority is independently
/// fetched and verified against the accepted current before persistence.
pub(crate) async fn install_accepted_welcome(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    accepted_source: &AcceptedWelcomeCommit,
    claim: &VerifiedWelcomeClaim,
) -> Result<MlsInstallOutcome, String> {
    let accepted_commit = accepted_source.full()?;
    let transition = accepted_mls_transition(accepted_commit)?;
    // Bootstrap and stream convergence can observe the same delivery while
    // the first installer awaits roster evidence or its durable flush. Hold
    // this asynchronous lock through persistence, then recheck the checkpoint
    // below so only one installer signs the immutable consume command and no
    // later installer replaces an already advanced receive ratchet.
    let _welcome_install = welcome_install_lock().lock().await;
    state.read(|store| accepted_source.check_install(store, authority))?;
    if state.read(|store| {
        transition.effective_scope.realm_id().is_some_and(|id| {
            store.realm_projection_has_retired_minimal_metadata_marker(id.as_str())
        })
    }) {
        return Err("retired minimal-metadata Realm marker cannot install a Welcome".to_owned());
    }
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let snapshot_secret =
        super::super::load_device_checkpoint_secret(secure_store.as_ref(), authority, device_id)
            .map_err(describe)?;
    let endpoint = welcome_endpoint_identity(delivery, authority, device_id)?;
    if state.read(|store| store.installed_welcome_matches(delivery))? {
        // A cancelled installer may still have its write staged.
        state
            .read(|store| store.begin_durable_flush())
            .map_err(describe)?
            .wait()
            .await
            .map_err(describe)?;
        return Ok(MlsInstallOutcome::AlreadyCurrent);
    }

    let private_state = super::super::load_mls_key_package_identity_state(
        secure_store.as_ref(),
        authority,
        device_id,
        &claim.record.keypackage_ref,
    )
    .map_err(describe)?
    .ok_or_else(|| "accepted Welcome KeyPackage private state is unavailable".to_owned())?;
    #[cfg(not(test))]
    let restore = arkret_sdk::ArkretMlsIdentity::restore_from_private_state;
    #[cfg(test)]
    let restore = arkret_sdk::ArkretMlsIdentity::restore_test_codec_identity;
    let identity = restore(
        delivery.recipient_actor_id.clone(),
        endpoint.clone(),
        &private_state,
    )
    .map_err(describe)?;
    if identity.endpoint_identity() != endpoint {
        return Err(
            "accepted MLS Welcome is not addressed to the locally persisted KeyPackage endpoint"
                .to_owned(),
        );
    }
    let mut group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
        identity,
        delivery,
        accepted_commit,
    )
    .map_err(describe)?;

    let roster_history = crate::mls::roster_install::install_initial_welcome_roster_from_service(
        api,
        state,
        &mut group,
        accepted_commit,
        authority,
    )
    .await?;
    // device-lifecycle.md §9: the consume this endpoint owes is signed now
    // and becomes durable with the joined group; it is sent only after both
    // are durable.
    let consume = crate::mls::welcome_consume::sign_welcome_consume(
        delivery,
        &claim.outcome,
        authority,
        device_id,
        &claim.station,
        transition.next_epoch,
    )?;
    let installed = persist_joined_welcome(
        state,
        &transition,
        &group,
        &snapshot_secret,
        transition.event().event_id.clone(),
        &consume,
        claim.record.last_resort != Some(true),
        accepted_source,
        authority,
        roster_history,
    )
    .await?;
    if claim.record.last_resort != Some(true) {
        super::super::retire_installed_key_package(
            secure_store.as_ref(),
            authority,
            device_id,
            &claim.record.keypackage_ref,
        )
        .await
        .map_err(describe)?;
    }
    Ok(installed)
}

/// Send every consume command this device durably owes, exactly as signed,
/// and forget the ones its Station settled (device-lifecycle.md §9). A lost
/// response keeps the command owed for the next pass.
pub(crate) async fn deliver_owed_keypackage_consumes(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
) {
    // Pending intents become visible in memory before their durable barrier
    // resolves. Another convergence pass must not send one during installation.
    let _welcome_install = welcome_install_lock().lock().await;
    if !state.read(|store| store.has_staged_keypackage_consumes()) {
        return;
    }
    let session = state.read(|store| {
        (
            store.active_authority(),
            store.current_generation(),
            crate::identity::device_directory::cache_epoch(),
        )
    });
    let current = |store: &crate::state::LocalStateStore| {
        store.active_authority() == session.0
            && store.current_generation() == session.1
            && crate::identity::device_directory::cache_epoch() == session.2
    };
    // A cancelled installer may leave an exact pending tuple in the single-writer
    // queue. Retry its durable barrier before reading commands from storage.
    let barrier = match state.read(|store| store.begin_durable_flush()) {
        Ok(barrier) => barrier,
        Err(error) => {
            tracing::warn!(%error, "MLS consume durability remains pending");
            return;
        }
    };
    if let Err(error) = barrier.wait().await {
        tracing::warn!(%error, "MLS consume durability remains pending");
        return;
    }
    if !state.read(current) {
        return;
    }
    let owed = match crate::mls::read_durable_consumes(state).await {
        Ok(owed) => owed,
        Err(error) => {
            tracing::warn!(%error, "MLS consume durable read remains pending");
            return;
        }
    };
    if owed.is_empty() {
        return;
    }
    let clients = crate::transport::EndpointClients::new(api.clone());
    let attempts = crate::mls::welcome_consume::drain_owed_consumes(owed, |(_, request)| {
        let clients = clients.clone();
        let active = state.read(current);
        async move {
            if !active {
                return crate::mls::welcome_consume::ConsumeAttempt::Retry(
                    "session replaced".into(),
                );
            }
            if let Err(error) = crate::mls::welcome_consume::recipient_fence(&request) {
                return crate::mls::welcome_consume::ConsumeAttempt::Retry(error.to_string());
            }
            // Recovery after the group was committed but the keystore deletion was interrupted.
            if state.read(|store| store.installed_single_use_claim(request.claim_id.as_str())) {
                let durable = &request;
                if let arkret_sdk::RecipientMlsDurableSigner::Device {
                    recipient_account_id,
                    recipient_device_id,
                    ..
                } = &durable.recipient
                {
                    let secrets = crate::secure_key_store::default_secure_key_store("inkson");
                    if let Err(error) = super::super::retire_installed_key_package(
                        secrets.as_ref(),
                        recipient_account_id,
                        recipient_device_id,
                        durable.keypackage_ref.as_str(),
                    )
                    .await
                    {
                        return crate::mls::welcome_consume::ConsumeAttempt::Retry(
                            error.to_string(),
                        );
                    }
                }
            }
            crate::mls::welcome_consume::classify_consume_response(
                &clients.mls().consume_key_package(&request).await,
            )
        }
    })
    .await;
    for ((claim_id, _), attempt) in attempts {
        match &attempt {
            crate::mls::welcome_consume::ConsumeAttempt::Consumed => {}
            crate::mls::welcome_consume::ConsumeAttempt::Retry(error) => {
                tracing::debug!(%claim_id, %error, "KeyPackage consume stays owed");
                continue;
            }
            crate::mls::welcome_consume::ConsumeAttempt::Refused(error) => {
                tracing::warn!(%claim_id, %error, "KeyPackage consume was refused");
            }
        }
        match state.write(|store| {
            if !current(store) {
                return Err("MLS consume completion belongs to a replaced session".into());
            }
            store.forget_pending_keypackage_consume(&claim_id)
        }) {
            Ok(barrier) => {
                if let Err(error) = barrier.wait().await {
                    tracing::warn!(%claim_id, %error, "settled KeyPackage consume not forgotten");
                }
            }
            Err(error) => {
                tracing::warn!(%claim_id, %error, "settled KeyPackage consume not forgotten");
            }
        }
    }
}

/// Whether this endpoint retains a Welcome that still needs installation.
pub(crate) fn has_pending_mls_welcome_for_endpoint(
    store: &crate::state::LocalStateStore,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> bool {
    crate::mls::welcome_delivery::pending_welcome_deliveries(&store.to_device_inbox())
        .iter()
        .any(|delivery| {
            let endpoint = garth::LocalMlsEndpoint::device(
                delivery.effective_scope.clone(),
                arkret_sdk::ActorId::account(authority.clone()),
                device_id.clone(),
            );
            garth::mls::welcome_matches_endpoint(delivery, &endpoint)
                && !store.installed_welcome_matches(delivery).unwrap_or(false)
        })
}
