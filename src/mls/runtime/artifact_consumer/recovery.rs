use super::*;

/// Join every encrypted scope this device has been Welcomed into but has not
/// installed yet.
///
/// A Welcome is not an Event: it is a producer-signed `MlsWelcomeDelivery`
/// journalled into this device's durable to-device inbox, and the epoch it
/// joins at lives in the accepted `ak.mls.commit` it names. So one convergence
/// pass is exactly: read the journalled deliveries addressed to this endpoint,
/// resolve each one's accepted Commit on the scope's own independent stream,
/// and install it.
///
/// Each original delivery is installed at most once. An active newer leaf may
/// coexist with an unprocessed older Welcome for this endpoint.
///
/// One delivery that cannot be installed never fails the pass. It stays in the
/// inbox and is retried on the next pass, because a Welcome whose Commit has
/// not reached this Station replica yet, or whose roster needs Add-authority
/// evidence this device has not received, is pending rather than wrong. The
/// returned count is the number of scopes actually joined.
pub(crate) async fn converge_accepted_mls_artifacts(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<usize, String> {
    deliver_owed_keypackage_consumes(api, state).await;
    let deliveries = state.read(|store| {
        crate::mls::welcome_delivery::pending_welcome_deliveries(&store.to_device_inbox())
    });
    let actor_id = arkret_sdk::ActorId::account(authority.clone());
    let mut applied = 0;
    for delivery in deliveries {
        let endpoint = garth::LocalMlsEndpoint::device(
            delivery.effective_scope.clone(),
            actor_id.clone(),
            device_id.clone(),
        );
        if !garth::mls::welcome_matches_endpoint(&delivery, &endpoint) {
            continue;
        }
        if state
            .read(|store| store.installed_welcome_matches(&delivery))
            .unwrap_or(false)
        {
            continue;
        }
        let accepted_commit = match accepted_commit_for_welcome(api, &delivery).await {
            Ok(Some(item)) => item,
            Ok(None) => {
                tracing::debug!(
                    welcome = %delivery.welcome_id.as_str(),
                    commit = %delivery.commit_event_ref.as_str(),
                    "accepted MLS Commit for a pending Welcome is not on the scope stream yet",
                );
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    welcome = %delivery.welcome_id.as_str(),
                    %error,
                    "resolving the accepted Commit for a pending Welcome failed",
                );
                continue;
            }
        };
        // device-lifecycle.md §9.2.4: the claim is read from this device's
        // own Station and verified before the Welcome is decrypted; a read or
        // binding failure leaves the Welcome undecrypted in the inbox.
        let claim = match verified_welcome_claim(
            api,
            &delivery,
            &endpoint,
            accepted_commit.full()?,
            device_id,
        )
        .await
        {
            Ok(claim) => claim,
            Err(error) => {
                tracing::warn!(
                    welcome = %delivery.welcome_id.as_str(),
                    %error,
                    "MLS Welcome claim is not verified; the Welcome stays undecrypted",
                );
                continue;
            }
        };
        match install_accepted_welcome(
            api,
            state,
            authority,
            device_id,
            &delivery,
            &accepted_commit,
            &claim,
        )
        .await
        {
            Ok(MlsInstallOutcome::Applied) => applied += 1,
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    welcome = %delivery.welcome_id.as_str(),
                    %error,
                    "accepted MLS Welcome is not installable yet",
                );
            }
        }
    }
    if applied > 0 {
        deliver_owed_keypackage_consumes(api, state).await;
    }
    let scopes = state.read(|store| store.mls_scopes_needing_tail_recovery());
    for scope in scopes {
        applied += recover_remote_tail(api, state, authority, device_id, &scope).await?;
    }
    Ok(applied)
}

pub(in super::super) fn refreeze_recovery_base(
    actual: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    requested: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
) -> Result<garth::mls::checkpoint::MlsLocalCheckpointEnvelope, String> {
    if actual.scope_key != requested.scope_key
        || actual.group_id != requested.group_id
        || actual.epoch != requested.epoch
        || actual.admission_epoch != requested.admission_epoch
        || actual.group_state_event_id != requested.group_state_event_id
        || actual.group_state_event_id.is_none()
        || actual.aead_version != requested.aead_version
    {
        return Err("MLS recovery accepted local base changed during proof acquisition".into());
    }
    Ok(actual.clone())
}

pub(in super::super) fn require_unchanged_recovery_base(
    actual: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    expected: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    reference: &arkret_sdk::EventId,
    epoch: u64,
) -> Result<(), String> {
    if actual.epoch != epoch
        || actual.group_state_event_id.as_ref() != Some(reference)
        || actual != expected
    {
        return Err(
            "MLS recovery local base or private ratchet changed before installation".into(),
        );
    }
    Ok(())
}

pub(super) async fn own_recovery_tail(
    client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    scope: &arkret_sdk::ScopeRef,
    base_ref: &arkret_sdk::EventId,
) -> Result<OwnRecoveryTail, String> {
    let stream =
        arkret_wire::StreamRef::from_scope(scope.authority_scope(), None).map_err(describe)?;
    let snapshot = client.snapshot_head(&stream).await.map_err(describe)?;
    let mut replica = garth::own_station_results::OwnStationReplica::for_stream(stream.clone());
    replica
        .install_bound_snapshot(&snapshot)
        .map_err(describe)?;
    let cut = snapshot.value().map_err(describe)?;
    let head = cut
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or("MLS recovery current omits its independent stream")?
        .clone();
    let floor = cut
        .retention_and_history_floor
        .stream_floors
        .iter()
        .find(|floor| floor.stream_ref == stream)
        .ok_or("MLS recovery current omits its history floor")?
        .oldest_position;
    let mut currents = cut
        .current_state_entries
        .iter()
        .filter_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MlsGroup { scope_ref },
                value,
                ..
            } if scope_ref == scope => Some(value),
            _ => None,
        });
    let current: arkret_wire::MlsGroupValue = serde_json::from_value(
        currents
            .next()
            .ok_or("MLS recovery current omits the scope MLS result")?
            .clone(),
    )
    .map_err(describe)?;
    if currents.next().is_some() || current.effective_scope != *scope {
        return Err("MLS recovery current has duplicate or mismatched scope".into());
    }
    // GET supplies only the candidate coordinates. An actual exact scan must
    // re-admit the original and its historical producer before it is a base.
    let candidate = client
        .committed_event_get(base_ref)
        .await
        .map_err(|error| format!("read the accepted MLS recovery base {base_ref} from the recipient's Station: {error}"))?;
    let CommittedEventView::Full(base) = candidate.value().map_err(describe)? else {
        return Err("MLS recovery installed base is withheld".into());
    };
    if base.event.event_id != *base_ref
        || base.event.scope_ref != *scope
        || base.commit.stream_ref != stream
        || base.commit.stream_position < floor
        || base.commit.stream_position > head.stream_position
        || base.commit.governance_generation > cut.governance_generation
    {
        return Err("MLS recovery base is outside its exact scope/current floor".into());
    }
    let reference = arkret_wire::CommittedEventRef {
        event_id: base_ref.clone(),
        commit_id: base.commit.commit_id.clone(),
        stream_ref: stream.clone(),
        stream_position: base.commit.stream_position,
    };
    let anchor = client
        .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: garth::own_station_results::exact_row_direction(reference.stream_position)
                .map_err(describe)?,
            limit: 1,
        })
        .await
        .map_err(describe)?;
    if anchor
        .value()
        .map_err(describe)?
        .committed_events
        .as_slice()
        != [CommittedEventView::Full(base.clone())]
        || anchor
            .value()
            .map_err(describe)?
            .readable_floor
            .as_ref()
            .map(|floor| floor.oldest_position)
            != Some(floor)
    {
        return Err("MLS recovery base scan changed its original or current floor".into());
    }
    let base_head = arkret_wire::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: reference.stream_position,
        commit_id: reference.commit_id,
    };
    replica
        .restore_bound_head(&client, &base_head, anchor.clone())
        .await
        .map_err(describe)?;
    candidate.value().map_err(describe)?;
    let mut after = base_head.stream_position;
    let mut pages = Vec::new();
    let mut retained_bytes = serde_json::to_vec(anchor.value().map_err(describe)?)
        .map_err(describe)?
        .len();
    if retained_bytes > MAX_RECOVERY_MATERIAL_BYTES {
        return Err("MLS recovery base exceeds bounded in-memory capacity".into());
    }
    let mut target_seen = *base_ref == current.current_mls_commit_event_ref;
    while after < head.stream_position {
        let remaining = head.stream_position - after;
        let response = client
            .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::After(Some(after)),
                limit: remaining.min(200) as u16,
            })
            .await
            .map_err(describe)?;
        let page = replica
            .apply_bound_scan(&client, response)
            .await
            .map_err(describe)?;
        if page.rows().map_err(describe)?.is_empty() {
            return Err("MLS recovery stream ends before its exact current head".into());
        }
        after = replica
            .head(&stream)
            .ok_or("MLS recovery scan has no continuous head")?
            .stream_position;
        let relevant = page.rows().map_err(describe)?.iter().any(|row| match row {
            CommittedEventView::Full(full) => {
                full.event.event_id == current.current_mls_commit_event_ref
                    || matches!(
                        full.event.kind,
                        arkret_sdk::EventKind::MlsGenesis | arkret_sdk::EventKind::MlsCommit
                    )
            }
            CommittedEventView::Withheld(_) => !target_seen,
        });
        target_seen |= page
            .rows()
            .map_err(describe)?
            .iter()
            .any(|row| row.commit().event_ref == current.current_mls_commit_event_ref);
        if relevant {
            retained_bytes = retained_bytes
                .checked_add(
                    serde_json::to_vec(page.rows().map_err(describe)?)
                        .map_err(describe)?
                        .len(),
                )
                .ok_or("MLS recovery proof size overflow")?;
            if retained_bytes > MAX_RECOVERY_MATERIAL_BYTES {
                return Err("MLS recovery artifacts exceed bounded in-memory capacity".into());
            }
            pages.push(page);
        }
        // Unrelated ordinary pages have already advanced the closed replica;
        // releasing them places no limit on the total historical span.
    }
    if replica.head(&stream) != Some(&head) {
        return Err("MLS recovery scan forks its exact current head".into());
    }
    let tail = OwnRecoveryTail {
        client,
        snapshot,
        anchor,
        pages,
        current,
        replica,
        expected_head: head,
    };
    tail.check_session()?;
    Ok(tail)
}

pub(crate) async fn recover_remote_tail(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    scope: &arkret_sdk::ScopeRef,
) -> Result<usize, String> {
    let group_id = scope.canonical_mls_group_id().map_err(describe)?;
    let requested_base = state
        .read(|store| store.mls_checkpoint_for_scope_and_group(scope, group_id.as_str()))
        .ok_or("MLS recovery has no local checkpoint")?;
    let requested_base_ref = requested_base
        .group_state_event_id
        .as_ref()
        .ok_or("MLS recovery has no accepted local base")?;
    let tail = own_recovery_tail(
        crate::transport::own_station_results::client_for_http(api.http())
            .await
            .map_err(describe)?,
        scope,
        requested_base_ref,
    )
    .await?;
    let rows = tail.full_rows()?;
    let _install = welcome_install_lock().lock().await;
    tail.check_session()?;
    let current = tail.current.clone();
    let base = state.read(|store| {
        let actual = store
            .mls_checkpoint_for_scope_and_group(scope, group_id.as_str())
            .ok_or("MLS recovery local base disappeared")?;
        let frozen = refreeze_recovery_base(&actual, &requested_base)?;
        tail.check_install(
            store,
            authority,
            scope,
            requested_base_ref,
            requested_base.epoch,
            &frozen,
        )?;
        Ok::<_, String>(frozen)
    })?;
    if base.epoch >= current.epoch {
        return Ok(0);
    }
    let mut base_ref = base
        .group_state_event_id
        .clone()
        .ok_or_else(|| "MLS recovery has no accepted local base".to_owned())?;
    let base_position = rows
        .iter()
        .position(|row| row.event.event_id == base_ref)
        .ok_or_else(|| "authorized MLS tail does not disclose the installed base".to_owned())?;
    let base_transition = accepted_mls_transition(&rows[base_position])?;
    if base_transition.effective_scope != *scope
        || base_transition.next_epoch != base.epoch
        || base_transition.mls_group_id != group_id
    {
        return Err("verified MLS base differs from the local checkpoint".to_owned());
    }
    let target_position = rows
        .iter()
        .position(|row| row.event.event_id == current.current_mls_commit_event_ref)
        .ok_or_else(|| "authorized MLS tail does not reach verified current".to_owned())?;
    if target_position <= base_position {
        return Err("MLS recovery current precedes its base".to_owned());
    }
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret = super::super::load_device_checkpoint_secret(secure.as_ref(), authority, device_id)
        .map_err(describe)?;
    let mut group =
        crate::mls::persistence::restore_envelope(&base, &secret, base.epoch).map_err(describe)?;
    if group.scope() != scope
        || group.identity().actor_id != arkret_sdk::ActorId::account(authority.clone())
        || group.identity().endpoint
            != (arkret_sdk::MlsEndpointIdentity::HumanDevice {
                principal_id: authority.principal_id.clone(),
                device_id: device_id.clone(),
            })
    {
        return Err("MLS recovery checkpoint belongs to another endpoint".to_owned());
    }
    group
        .verify_installed_historical_base(&rows[base_position], &base_ref)
        .map_err(describe)?;
    let mut expected_checkpoint = base.clone();
    let mut applied = 0;
    for item in &rows[base_position + 1..=target_position] {
        if item.event.kind != arkret_sdk::EventKind::MlsCommit {
            continue;
        }
        let transition = accepted_mls_transition(item)?;
        if transition.effective_scope != *scope || transition.previous_epoch != group.epoch() {
            return Err("MLS recovery tail is not a continuous epoch lineage".to_owned());
        }
        let before = readmission::Step::capture(state, &group, &base_ref);
        group
            .install_recovered_remote_commit(item, &base_ref)
            .map_err(describe)?;
        crate::mls::roster_install::install_welcome_roster_from_service(
            api, state, &mut group, item, authority,
        )
        .await?;
        let step = match readmission::Step::verified(
            readmission::Evidence::Remote(&tail),
            state,
            &transition,
            before,
            &group,
        )
        .await
        {
            Ok(step) => step,
            Err(_) => {
                // Keep this scope at its last durable predecessor for retry.
                // Other scopes must still get their recovery turn.
                tail.check_session()?;
                tracing::warn!("MLS readmission evidence unavailable, retaining the recovery base");
                return Ok(applied);
            }
        };
        let envelope =
            sealed_checkpoint(state, &item.event.event_id, &transition, &group, &secret)?;
        let (barrier, written_checkpoint) = state.write(|store| {
            tail.check_install(
                store,
                authority,
                scope,
                &base_ref,
                transition.previous_epoch,
                &expected_checkpoint,
            )?;
            let barrier = store.install_recovered_mls_transition(
                scope,
                envelope,
                &item.event.event_id,
                |store| {
                    if let Some(step) = &step {
                        step.record(store, &transition);
                    }
                },
            )?;
            // Capture exactly this write while still holding the same state
            // critical section, never a later receive/send write-back.
            let written = store
                .mls_checkpoint_for_scope_and_group(scope, group_id.as_str())
                .ok_or("MLS recovery installation did not store its checkpoint")?;
            Ok::<_, String>((barrier, written))
        })?;
        barrier.wait().await.map_err(describe)?;
        tail.check_session()?;
        base_ref = item.event.event_id.clone();
        expected_checkpoint = written_checkpoint;
        applied += 1;
    }
    if group.epoch() != current.epoch || base_ref != current.current_mls_commit_event_ref {
        return Err("MLS recovery tail did not materialize verified current".to_owned());
    }
    Ok(applied)
}

/// The claim record a Welcome names, read through
/// `ak.self.keys.keypackage_claim.read.resolve.v1` from this device's own Station
/// with its receipt verified, and bound to the delivery, this endpoint's
/// current device authorization and the accepted Commit's inline Add.
pub(super) async fn verified_welcome_claim(
    api: &crate::transport::TransportClient,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    endpoint: &garth::LocalMlsEndpoint,
    accepted_commit: &CommittedEventFullView,
    device_id: &arkret_sdk::DeviceId,
) -> Result<VerifiedWelcomeClaim, String> {
    let clients = crate::transport::EndpointClients::new(api.clone());
    let (outcome, station) = clients
        .mls()
        .own_key_package_claim(&delivery.keypackage_claim_ref)
        .await
        .map_err(|error| format!("read the Welcome's KeyPackage claim: {error}"))?;
    let authorization = crate::mls::admission::current_requester_device_authorize_event_id(
        api.http(),
        device_id.as_str(),
    )
    .await?;
    let record = garth::mls::verify_welcome_claim(
        delivery,
        endpoint,
        accepted_commit,
        &outcome,
        &station,
        &authorization,
    )
    .map_err(describe)?;
    Ok(VerifiedWelcomeClaim {
        record,
        outcome,
        station,
    })
}

pub(super) async fn accepted_commit_for_welcome(
    api: &crate::transport::TransportClient,
    delivery: &arkret_wire::MlsWelcomeDelivery,
) -> Result<Option<AcceptedWelcomeCommit>, String> {
    let client = crate::transport::own_station_results::client_for_http(api.http())
        .await
        .map_err(describe)?;
    accepted_welcome_original(client, delivery).await
}
