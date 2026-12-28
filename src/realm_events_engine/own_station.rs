//! Ordinary Account projection through the accepted authenticated Station.
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use garth::current_ingest::closed_current_value as closed_value;
pub(super) use garth::current_ingest::validate_current_product;
use garth::history_recovery::window_pages_after;
use garth::own_station_results::OwnStationReplica;

use super::*;

/// Establish the live checkpoint before publishing completion of a local join.
/// Historical windows are verified independently. Live rows extend the
/// genuine own-Station current head through the ordinary verified follower.
pub(crate) async fn refresh_joined_realm(
    http: &arkret_sdk::http_client::Client,
    account: &arkret_sdk::AccountId,
    realm: &arkret_sdk::RealmId,
    state_store: crate::runtime::input::StateStoreHandle,
) -> garth::Result<()> {
    refresh_history(http, account, realm, state_store, true).await
}

/// A native detail read can install verified originals but must not start
/// outbound MLS history requests or grants.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn refresh_read_only_history(
    http: &arkret_sdk::http_client::Client,
    account: &arkret_sdk::AccountId,
    realm: &arkret_sdk::RealmId,
    state_store: crate::runtime::input::StateStoreHandle,
) -> garth::Result<()> {
    refresh_history(http, account, realm, state_store, false).await
}

async fn refresh_history(
    http: &arkret_sdk::http_client::Client,
    account: &arkret_sdk::AccountId,
    realm: &arkret_sdk::RealmId,
    state_store: crate::runtime::input::StateStoreHandle,
    reconcile_history_keys: bool,
) -> garth::Result<()> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    if client.session()?.account_id() != account {
        return Err(protocol("joined Realm belongs to another complete Account"));
    }
    let revision = std::rc::Rc::new(std::cell::Cell::new(0_u64));
    let read_revision = revision.clone();
    let write_revision = revision.clone();
    let projector = RealmIngestProjector {
        reconcile_history_keys,
        state_store,
        realm_id: realm.to_string(),
        digest_suite: realm_live_digest_suite(realm),
        realm_live_epoch: crate::runtime::input::ValueCell::new(
            move || read_revision.get(),
            move |value| write_revision.set(value),
            move |update| {
                let mut value = revision.get();
                update(&mut value);
                revision.set(value);
            },
        ),
        message_stream_hub: None,
    };
    let active = || client.check_session().is_ok();
    let mut current = OwnStationReplica::new(realm.clone());
    // Acceptance is already committed. Retry only the read of a superseded
    // authority cut, never the invite write or an authorization refusal.
    for attempt in 0..3 {
        client.check_session()?;
        let result = super::own_live::drain(
            &client,
            realm,
            &StreamRef::Realm {
                realm_id: realm.clone(),
            },
            &projector,
            &active,
            &mut current,
        )
        .await;
        if !super::snapshot_cut_changed(&result) || attempt == 2 {
            result?;
            client.check_session()?;
            return Ok(());
        }
        crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
    }
    unreachable!("the bounded joined-cut loop always returns")
}

/// Read back an accepted private write without depending on a live hint rail.
/// The existing follower owns original-cut admission, complete native tails,
/// transactional current/history installation and its durable barrier.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn refresh_accepted_sidecar<F: Fn() -> bool>(
    http: &arkret_sdk::http_client::Client,
    account: &arkret_sdk::AccountId,
    request_epoch: u64,
    sidecar: &arkret_sdk::RealmId,
    event: &arkret_sdk::EventId,
    state_store: crate::runtime::input::StateStoreHandle,
    active: F,
) -> garth::Result<()> {
    refresh_sidecar_history(
        http,
        account,
        request_epoch,
        sidecar,
        state_store.clone(),
        &active,
    )
    .await?;
    state_store.read(|store| require_accepted_sidecar_event(store, account, sidecar, event))
}

/// Obtain native private originals through the existing verified follower.
/// A typed current alone cannot supply the accepted MLS governance binding
/// required by roster repair, nor does it establish downloaded history.
pub(crate) async fn refresh_sidecar_history<F: Fn() -> bool>(
    http: &arkret_sdk::http_client::Client,
    account: &arkret_sdk::AccountId,
    request_epoch: u64,
    sidecar: &arkret_sdk::RealmId,
    state_store: crate::runtime::input::StateStoreHandle,
    active: F,
) -> garth::Result<()> {
    if !active() {
        return Err(protocol(
            "accepted Sidecar readback belongs to a replaced session",
        ));
    }
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    require_readback_session(&client, account, request_epoch)?;
    if !active() {
        return Err(protocol(
            "accepted Sidecar readback belongs to a replaced session",
        ));
    }
    let session_active = || require_readback_session(&client, account, request_epoch).is_ok();
    super::own_live::read_sidecar(&client, sidecar, &state_store, &session_active).await?;
    require_readback_session(&client, account, request_epoch)?;
    if !active() {
        return Err(protocol(
            "accepted Sidecar readback belongs to a replaced session",
        ));
    }
    Ok(())
}

fn require_readback_session(
    client: &OwnStationStateClient,
    account: &arkret_sdk::AccountId,
    request_epoch: u64,
) -> garth::Result<()> {
    client.check_session()?;
    if client.session()?.account_id() != account
        || crate::identity::device_directory::session_cache_epoch() != request_epoch
    {
        return Err(protocol(
            "accepted Sidecar readback belongs to a replaced session",
        ));
    }
    Ok(())
}

fn verified_sidecar_project(
    store: &crate::state::LocalStateStore,
    account: &arkret_sdk::AccountId,
    id: &arkret_sdk::RealmId,
) -> garth::Result<arkret_sdk::RealmId> {
    use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
    let (snapshot, _) = store
        .verified_sidecar_inputs(id.as_str())
        .map_err(protocol)?;
    let (_, value) = snapshot.sidecar_history_definition().map_err(protocol)?;
    let sidecar: arkret_sdk::Sidecar = serde_json::from_value(value.clone()).map_err(protocol)?;
    sidecar.validate_shape().map_err(protocol)?;
    if &sidecar.id != id || &sidecar.controller_account_id != account {
        return Err(protocol(
            "Private readback belongs to another controller or stream",
        ));
    }
    Ok(sidecar.source_realm_id)
}

fn require_accepted_sidecar_event(
    store: &crate::state::LocalStateStore,
    account: &arkret_sdk::AccountId,
    sidecar: &arkret_sdk::RealmId,
    event: &arkret_sdk::EventId,
) -> garth::Result<()> {
    let project = verified_sidecar_project(store, account, sidecar)?;
    let projections =
        crate::sidecar::cached_sidecar_exchange_projections(store, account, project.as_str())
            .map_err(protocol)?;
    if !projections.iter().any(|projection| {
        projection.realm_id == *sidecar && projection.private_request_event_id == *event
    }) {
        return Err(protocol(
            "accepted private request is awaiting its verified native history",
        ));
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod accepted_readback_tests;

pub(crate) async fn recover_isolated_stream(
    http: &arkret_sdk::http_client::Client,
    store: &crate::runtime::input::StateStoreHandle,
    target: &arkret_sdk::CommitStreamHead,
    selected_private: Option<&StreamRef>,
) -> garth::Result<()> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let stream = &target.stream_ref;
    let realm = stream.require_realm_id().map_err(protocol)?;
    let response = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    let snapshot = response.value()?;
    let current = snapshot
        .visible_stream_heads
        .iter()
        .find(|h| &h.stream_ref == stream)
        .ok_or(garth::Error::AuthorityCutBehind)?;
    if current.stream_position < target.stream_position {
        return Err(garth::Error::AuthorityCutBehind);
    }
    let private = snapshot.sidecar_history_definition().is_ok();
    if private || selected_private == Some(stream) {
        if !private || selected_private != Some(stream) {
            return Err(garth::Error::AuthorityCutBehind);
        }
        garth::own_station_results::consume_bound_snapshot(&response, stream)?;
        let (reference, _) = snapshot.sidecar_history_definition()?;
        garth::own_station_results::read_sidecar_history_create(&client, &response, &reference)
            .await?;
    }
    let window = arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow {
        stream_ref: stream.clone(),
        head_commit_ref: current.commit_id.clone(),
        next_position: current
            .stream_position
            .checked_add(1)
            .ok_or_else(|| protocol("stream overflow"))?,
        limited: true,
        complete: true,
        max_window_event_count: 200,
        e2ee_epoch: None,
    };
    let checkpoint = store
        .read(|state| state.verified_commit_stream_cursor(stream))
        .map_err(garth::Error::Storage)?
        .filter(|head| head.stream_position < target.stream_position);
    let mut proof = VerifiedAccountFrame::default();
    admit_stream_window(
        &client,
        Some(&response),
        &mut Default::default(),
        &mut proof,
        &window,
        vec![],
        private,
        checkpoint.as_ref(),
    )
    .await?;
    proof.own_client = Some(client);
    store.read(|state| proof.check_verified_forks(state))?;
    if !proof.verified_forks.is_empty() {
        return store
            .write(|state| {
                proof.project_transaction(state, |state| {
                    for fork in &proof.verified_forks {
                        state.freeze_verified_fork(fork)?;
                    }
                    Ok(())
                })
            })
            .map_err(garth::Error::Storage);
    }
    let mut blocked = [(stream.clone(), target.clone())].into();
    proof.reconcile_isolation(&mut blocked)?;
    if !blocked.is_empty() {
        return Err(garth::Error::AuthorityCutBehind);
    }
    store
        .write(|state| {
            proof.project_transaction(state, |state| {
                if !state.isolated_heads().contains(target) {
                    return Ok(());
                }
                for page in proof.own_pages() {
                    state.ingest_verified_message_history(page)?;
                    crate::identity::agent_signer_evidence::index_verified_committed_page(
                        state, page,
                    )?;
                }
                proof.stage_own_checkpoints(state)?;
                if private {
                    state.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
                        snapshot: snapshot.clone(),
                    })?;
                }
                Ok(())
            })
        })
        .map_err(garth::Error::Storage)
}

async fn admit_account_delta(
    client: &OwnStationStateClient,
    realm_id: &arkret_sdk::RealmId,
    entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    recovery: &mut super::AccountRecoveryHistory,
    accepted: &mut VerifiedAccountFrame,
) -> garth::Result<bool> {
    let Some(current) = &entry.current else {
        return Ok(false);
    };
    let Some((session, baseline)) = recovery.current_by_realm.get(realm_id) else {
        return Ok(false);
    };
    let Some(snapshot) = baseline.snapshot() else {
        return Ok(false);
    };
    let windows = entry.streams.as_deref().unwrap_or_default();
    if client.session()? != session
        || entry.baseline.is_some()
        || entry.streams_limited == Some(true)
        || current.realm_id != *realm_id
        || current.governance_generation != snapshot.governance_generation
        || current.stream_heads.len() != snapshot.visible_stream_heads.len()
        || current.stream_heads.iter().any(|h| {
            !snapshot
                .visible_stream_heads
                .iter()
                .any(|s| s.stream_ref == h.stream_ref)
        })
        || windows.iter().any(|w| !w.complete || w.limited)
    {
        return Ok(false);
    }
    current.validate().map_err(protocol)?;
    let mut claimed: BTreeMap<_, Vec<_>> = claimed_rows_by_stream(realm_id, entry)?
        .into_iter()
        .map(|(stream, rows)| (stream, rows.into_iter().cloned().collect()))
        .collect();
    let mut gap = None;
    for h in &current.stream_heads {
        let Some(old) = recovery
            .prefixes
            .get(&h.stream_ref)
            .and_then(|p| p.head(&h.stream_ref))
        else {
            return Ok(false);
        };
        if !windows.iter().any(|w| w.stream_ref == h.stream_ref) && h != old {
            return Ok(false);
        }
    }
    for w in windows {
        let Some(head) = current
            .stream_heads
            .iter()
            .find(|h| h.stream_ref == w.stream_ref)
        else {
            return Ok(false);
        };
        let old = recovery.prefixes[&w.stream_ref]
            .head(&w.stream_ref)
            .unwrap();
        let rows = claimed
            .get(&w.stream_ref)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if head.stream_position.checked_add(1) != Some(w.next_position)
            || head.commit_id != w.head_commit_ref
            || rows.len() > 200
            || rows
                .iter()
                .any(|r| !matches!(r, CommittedEventView::Full(_)))
        {
            return Ok(false);
        }
        let Some(count) = head.stream_position.checked_sub(old.stream_position) else {
            return Ok(false);
        };
        if count > 200 || count < rows.len() as u64 || count > rows.len() as u64 + 1 {
            return Ok(false);
        }
        let mut supplied = rows.iter().peekable();
        for offset in 1..=count {
            let position = old.stream_position + offset;
            if supplied
                .peek()
                .is_some_and(|r| r.commit().stream_position == position)
            {
                supplied.next();
            } else if gap
                .replace((w.stream_ref.clone(), position, (offset - 1) as usize))
                .is_some()
            {
                return Ok(false);
            }
        }
        if supplied.next().is_some() {
            return Ok(false);
        }
        if count == 0 && old != head {
            return Ok(false);
        }
    }
    if let Some((stream, position, index)) = gap {
        let reply = match client
            .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::After(Some(position - 1)),
                limit: 1,
            })
            .await
            .map_err(garth::Error::from)
        {
            Ok(reply) => reply,
            Err(error) if isolated_read_failure(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        let [row @ CommittedEventView::Full(_)] = reply.value()?.committed_events.as_slice() else {
            return Ok(false);
        };
        if row.commit().stream_ref != stream || row.commit().stream_position != position {
            return Ok(false);
        }
        claimed
            .entry(stream)
            .or_default()
            .insert(index, row.clone());
    }
    let authority = if claimed.values().any(|rows| !rows.is_empty()) {
        Some(
            crate::transport::own_station_results::current_realm_authority_verified(
                &client.http_client()?,
                realm_id,
            )
            .await
            .map_err(protocol)?,
        )
    } else {
        None
    };
    for w in windows {
        let rows = claimed.remove(&w.stream_ref).unwrap_or_default();
        if rows.is_empty() {
            continue;
        }
        let mut replica = recovery.prefixes[&w.stream_ref].clone();
        let (_, authority, keys) = authority
            .as_ref()
            .ok_or_else(|| protocol("missing Account authority"))?;
        let page = match replica
            .apply_account_segment(client, &w.stream_ref, rows, authority, keys)
            .await
        {
            Ok(page) => page,
            Err(error) if isolated_read_failure(&error) => {
                client.check_session()?;
                accepted.isolate(w)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        if replica
            .head(&w.stream_ref)
            .is_none_or(|h| h.commit_id != w.head_commit_ref)
        {
            accepted.isolate(w)?;
            continue;
        }
        recovery
            .prefixes
            .insert(w.stream_ref.clone(), replica.clone());
        accepted.own_replicas.insert(w.stream_ref.clone(), replica);
        accepted.own_pages.push(page);
        accepted.own_windows.push((w.clone(), 1));
    }
    if !claimed.is_empty() {
        return Err(protocol("Account originals outside stream windows"));
    }
    Ok(true)
}

// Classify failures only inside an already identified stream read. Account
// authentication, local storage and session changes still abort the entire batch.
fn isolated_read_failure(error: &garth::Error) -> bool {
    use garth::Error;
    match error {
        Error::Api { status, .. } => matches!(status, 403 | 404 | 409 | 410 | 503),
        Error::Client(error) => matches!(
            error.as_ref(),
            arkret_sdk::http_client::Error::Protocol(_)
                | arkret_sdk::http_client::Error::Http(_)
                | arkret_sdk::http_client::Error::Api {
                    status: 403 | 404 | 409 | 410 | 503,
                    ..
                }
        ),
        Error::Http(_)
        | Error::Wire(_)
        | Error::Protocol(_)
        | Error::ExactSnapshotRefused(_)
        | Error::AuthorityCutBehind
        | Error::CanonicalJson(_) => true,
        other => other.is_stream_interruption(),
    }
}

pub(super) async fn account_frame(
    client: OwnStationStateClient,
    frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    recovery: &mut super::AccountRecoveryHistory,
) -> garth::Result<VerifiedAccountFrame> {
    frame.validate().map_err(protocol)?;
    let mut accepted = VerifiedAccountFrame::default();
    for (realm, entry) in frame.realms_page.iter().flat_map(|realms| &realms.entries) {
        // An unavailable entry carries no Realm projection to authenticate.
        // Reading that Realm's snapshot here can stop the Account rail before
        // it reaches the list removal for a former member.
        if entry.unavailable.is_some() {
            recovery
                .current_by_realm
                .retain(|id, _| id.as_str() != realm);
            recovery
                .prefixes
                .retain(|stream, _| stream.realm_id().is_none_or(|id| id.as_str() != realm));
            continue;
        }
        let realm_id = arkret_sdk::RealmId::new(realm.clone()).map_err(protocol)?;
        if frame.kind == arkret_sdk::sync::AccountSubscribeFrameKind::Delta
            && crate::runtime::boxed_future_from(|| {
                admit_account_delta(&client, &realm_id, entry, recovery, &mut accepted)
            })
            .await?
        {
            continue;
        }
        recovery
            .prefixes
            .retain(|stream, _| stream.realm_id() != Some(&realm_id));
        let historical_only = entry.current.is_none();
        let response = if historical_only {
            None
        } else {
            let stream_ref = StreamRef::Realm {
                realm_id: realm_id.clone(),
            };
            match client.snapshot_head(&stream_ref).await {
                Ok(response) => Some(response),
                Err(error) => {
                    let error = garth::Error::from(error);
                    if entry.streams.as_ref().is_none_or(Vec::is_empty)
                        || !isolated_read_failure(&error)
                    {
                        return Err(error);
                    }
                    client.session()?;
                    for window in entry.streams.iter().flatten() {
                        accepted.isolate(window)?;
                    }
                    continue;
                }
            }
        };
        let session = client.session()?;
        let mut current_replica = recovery
            .current_by_realm
            .get(&realm_id)
            .filter(|(saved, _)| saved == session)
            .map(|(_, replica)| replica.clone())
            .unwrap_or_else(|| OwnStationReplica::new(realm_id.clone()));
        let transition = if let Some(response) = &response {
            let transition =
                super::PinDisclosureTransition::install(&mut current_replica, response)?;
            validate_current_product(response.value()?, &realm_id)?;
            transition
        } else {
            None
        };
        let snapshot = response
            .as_ref()
            .map(|response| response.value())
            .transpose()?;
        let mut claimed = claimed_rows_by_stream(&realm_id, entry)?;
        for window in entry.streams.iter().flatten() {
            let rows = claimed.remove(&window.stream_ref).unwrap_or_default();
            admit_window(
                &client,
                response.as_ref(),
                recovery,
                &mut accepted,
                window,
                rows,
                false,
            )
            .await?;
        }
        if !claimed.is_empty() {
            return Err(protocol("Account originals have no independent window"));
        }
        if entry
            .streams
            .iter()
            .flatten()
            .any(|window| accepted.degraded_streams.contains_key(&window.stream_ref))
        {
            continue;
        }
        if let Some(current) = &entry.current {
            let snapshot = snapshot
                .ok_or_else(|| protocol("Account current has no verified current snapshot"))?;
            if !snapshot_covers_account_cut(snapshot, current) {
                return Err(protocol(
                    "own Station current snapshot does not cover the Account cut",
                ));
            }
            let same_cut = current.governance_generation == snapshot.governance_generation
                && current.stream_heads.len() == snapshot.visible_stream_heads.len()
                && current
                    .stream_heads
                    .iter()
                    .all(|head| snapshot.visible_stream_heads.contains(head));
            if same_cut
                && !current
                    .entries
                    .iter()
                    .all(|row| snapshot.current_state_entries.contains(row))
            {
                return Err(protocol(
                    "Account current row differs from its exact own Station snapshot",
                ));
            }
            for row in &snapshot.current_state_entries {
                if let arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmGenesis,
                    value,
                    ..
                } = row
                {
                    let genesis: arkret_sdk::RealmGenesis = closed_value(value, "realm_genesis")?;
                    genesis.validate().map_err(protocol)?;
                    accepted.genesis_roles.insert(
                        realm.clone(),
                        (genesis.purpose == arkret_sdk::RealmPurpose::DirectConversation)
                            .then_some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation),
                    );
                }
                if let arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::MlsGroup { scope_ref },
                    value,
                    ..
                } = row
                {
                    let group: arkret_wire::MlsGroupValue =
                        serde_json::from_value(value.clone()).map_err(protocol)?;
                    if &group.effective_scope != scope_ref {
                        return Err(protocol("own Station MLS selector has another scope"));
                    }
                }
            }
            if let Some(transition) = transition {
                accepted.pin_disclosures.insert(realm.clone(), transition);
            }
            if recovery.current_by_realm.len() >= 128
                && !recovery.current_by_realm.contains_key(&realm_id)
            {
                recovery.current_by_realm.clear();
                recovery.prefixes.clear();
            }
            recovery
                .current_by_realm
                .insert(realm_id.clone(), (session.clone(), current_replica));
            if accepted.degraded_streams.is_empty()
                && snapshot.visible_stream_heads.iter().all(|head| {
                    accepted
                        .own_replicas
                        .get(&head.stream_ref)
                        .and_then(|p| p.head(&head.stream_ref))
                        == Some(head)
                })
            {
                for head in &snapshot.visible_stream_heads {
                    recovery.prefixes.insert(
                        head.stream_ref.clone(),
                        accepted.own_replicas[&head.stream_ref].clone(),
                    );
                }
            }
            accepted.current_snapshots.insert(
                realm.clone(),
                VerifiedCurrentSnapshot {
                    snapshot: snapshot.clone(),
                },
            );
        }
    }
    for entry in frame.sidecar_windows.iter().flatten() {
        let window = &entry.window;
        let StreamRef::Realm {
            realm_id: sidecar_id,
        } = &window.stream_ref
        else {
            return Err(protocol(
                "Private subscription window does not select a Sidecar Realm",
            ));
        };
        let read: garth::Result<_> = async {
            let response = client.snapshot_head(&window.stream_ref).await?;
            let snapshot = response.value()?;
            // Publish current state only at the exact account cut.
            if !matches!(snapshot.visible_stream_heads.as_slice(), [head]
                if head.stream_ref==window.stream_ref
                && head.stream_position.checked_add(1)==Some(window.next_position)
                && head.commit_id==window.head_commit_ref)
            {
                return Err(garth::Error::AuthorityCutBehind);
            }
            {
                garth::own_station_results::consume_bound_snapshot(&response, &window.stream_ref)?;
                let (reference, _) = snapshot.sidecar_history_definition()?;
                garth::own_station_results::read_sidecar_history_create(
                    &client, &response, &reference,
                )
                .await?;
            }
            Ok(response)
        }
        .await;
        let response = match read {
            Ok(response) => Some(response),
            Err(error) if isolated_read_failure(&error) => {
                client.session()?;
                accepted.isolate(window)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        admit_window(
            &client,
            response.as_ref(),
            recovery,
            &mut accepted,
            window,
            entry.committed_events.iter().collect(),
            true,
        )
        .await?;
        if accepted.degraded_streams.contains_key(&window.stream_ref) {
            continue;
        }
        if let Some(snapshot) = response {
            accepted.private_snapshots.insert(
                sidecar_id.clone(),
                VerifiedCurrentSnapshot {
                    snapshot: snapshot.into_value()?,
                },
            );
        }
    }
    client.check_session()?;
    accepted.own_client = Some(client);
    Ok(accepted)
}

async fn admit_window(
    client: &OwnStationStateClient,
    response: Option<&super::OwnRealmSnapshot>,
    recovery: &mut super::AccountRecoveryHistory,
    accepted: &mut VerifiedAccountFrame,
    window: &arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    rows: Vec<&CommittedEventView>,
    is_sidecar: bool,
) -> garth::Result<()> {
    let result = admit_stream_window(
        client, response, recovery, accepted, window, rows, is_sidecar, None,
    )
    .await;
    match result {
        Err(error) if isolated_read_failure(&error) => {
            client.session()?;
            accepted.isolate(window)
        }
        other => other,
    }
}

async fn admit_stream_window(
    client: &OwnStationStateClient,
    response: Option<&super::OwnRealmSnapshot>,
    recovery: &mut super::AccountRecoveryHistory,
    accepted: &mut VerifiedAccountFrame,
    window: &arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    rows: Vec<&CommittedEventView>,
    is_sidecar: bool,
    checkpoint: Option<&arkret_sdk::CommitStreamHead>,
) -> garth::Result<()> {
    let session = client.session()?;
    let snapshot = response.map(|r| r.value()).transpose()?;
    // Exact frozen windows may reuse their already admitted capabilities.
    // A different local provider/grant or window requires fresh self reads.
    let cached = recovery.windows.remove(&window.stream_ref).filter(|saved| {
        // Retrying private history must recheck the exact basis at H even when a
        // later current cut or local session happens to look identical.
        !is_sidecar
            && saved.window == *window
            && &saved.session == session
            && saved.replica.snapshot() == snapshot
            && saved.pages.iter().all(|page| page.session() == session)
    });
    let (mut replica, cached_pages) = match cached {
        Some(saved) => (saved.replica, Some(saved.pages)),
        None => (
            if is_sidecar {
                let StreamRef::Realm { realm_id } = &window.stream_ref else {
                    return Err(protocol(
                        "Private subscription window does not select a Sidecar Realm",
                    ));
                };
                OwnStationReplica::for_sidecar(realm_id.clone())
            } else {
                OwnStationReplica::for_stream(window.stream_ref.clone())
            },
            None,
        ),
    };
    // Fresh current disclosure must still cover the admitted history;
    // install_bound_snapshot rejects a changed session, rollback or fork.
    if let Some(response) = response {
        replica.install_bound_snapshot(response)?;
    }
    let pages = match cached_pages {
        Some(pages) => Some(pages),
        None => {
            match crate::runtime::boxed_future_from(|| {
                window_pages_after(client, response, &mut replica, window, checkpoint)
            })
            .await
            {
                Err(error) if error.is_stream_interruption() => {
                    accepted.isolate(window)?;
                    return Ok(());
                }
                other => other?,
            }
        }
    };
    let Some(pages) = pages else {
        accepted.isolate(window)?;
        return Ok(());
    };
    let mut scanned = Vec::new();
    for page in &pages {
        scanned.extend(page.rows()?);
    }
    // Conflicting disclosed originals are terminal even when a later
    // row is missing. Absence alone is settled by the authenticated
    // window head below before requiring the complete exact row set.
    for claimed in &rows {
        if scanned.iter().any(|row| {
            row.commit().stream_ref == claimed.commit().stream_ref
                && row.commit().stream_position == claimed.commit().stream_position
        }) {
            require_exact_claimed_rows(std::slice::from_ref(claimed), &scanned)?;
        }
    }
    let expected = window
        .next_position
        .checked_sub(1)
        .ok_or_else(|| protocol("Account independent window has no head"))?;
    if replica.head(&window.stream_ref).is_none_or(|head| {
        head.stream_position != expected || head.commit_id != window.head_commit_ref
    }) {
        if replica.head(&window.stream_ref).is_some_and(|head| {
            head.stream_position < expected
                && (head.commit_id == window.head_commit_ref
                    || snapshot.is_some_and(|snapshot| {
                        snapshot.visible_stream_heads.iter().any(|signed| {
                            signed.stream_ref == window.stream_ref
                                && signed.stream_position == expected
                                && signed.commit_id == window.head_commit_ref
                        })
                    }))
        }) {
            accepted.isolate(window)?;
            return Ok(());
        }
        return Err(protocol(
            "Account window differs from own Station continuous stream",
        ));
    }
    require_exact_claimed_rows(&rows, &scanned)?;
    accepted
        .own_replicas
        .insert(window.stream_ref.clone(), replica);
    accepted.own_windows.push((window.clone(), pages.len()));
    accepted.own_pages.extend(pages);

    Ok(())
}
