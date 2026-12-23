//! Ordinary Account projection through the accepted authenticated Station.
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use garth::current_ingest::closed_current_value as closed_value;
pub(super) use garth::current_ingest::validate_current_product;
use garth::history_recovery::snapshot_window_basis;
pub(super) use garth::history_recovery::window_pages;
use garth::own_station_results::OwnStationReplica;

use super::*;

/// Establish the live checkpoint before publishing completion of a local join.
/// Limited historical windows remain preview; subsequent live rows extend this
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
        if !super::creator_cut_changed(&result) || attempt == 2 {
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

fn require_accepted_sidecar_event(
    store: &crate::state::LocalStateStore,
    account: &arkret_sdk::AccountId,
    sidecar: &arkret_sdk::RealmId,
    event: &arkret_sdk::EventId,
) -> garth::Result<()> {
    let projections =
        crate::sidecar::cached_sidecar_exchange_projections(store, account, sidecar.as_str())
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
            continue;
        }
        let realm_id = arkret_sdk::RealmId::new(realm.clone()).map_err(protocol)?;
        let response = Some(
            client
                .snapshot_head(&StreamRef::Realm {
                    realm_id: realm_id.clone(),
                })
                .await?,
        );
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
            if snapshot.current_state_entries.iter().any(|row| {
                matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::Pin { .. },
                        ..
                    }
                )
            }) {
                recovery
                    .current_by_realm
                    .insert(realm_id.clone(), (session.clone(), current_replica));
            } else {
                recovery.current_by_realm.remove(&realm_id);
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
        let response = if window.preview_only == Some(true) {
            None
        } else {
            let response = client.snapshot_head(&window.stream_ref).await?;
            let snapshot = response.value()?;
            // The historical anchor authenticates a prefix, never a later
            // current. Only publish a current at this exact account cut.
            if !matches!(snapshot.visible_stream_heads.as_slice(), [head]
                if head.stream_ref==window.stream_ref
                && head.stream_position.checked_add(1)==Some(window.next_position)
                && head.commit_id==window.head_commit_ref)
            {
                return Err(garth::Error::AuthorityCutBehind);
            }
            if snapshot_window_basis(window).is_some() {
                garth::own_station_results::consume_bound_snapshot(&response, &window.stream_ref)?;
                let (reference, _) = snapshot.sidecar_history_definition()?;
                garth::own_station_results::read_sidecar_history_create(
                    &client, &response, &reference,
                )
                .await?;
            }
            Some(response)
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
    response: Option<&super::CreatorOwnSnapshot>,
    recovery: &mut super::AccountRecoveryHistory,
    accepted: &mut VerifiedAccountFrame,
    window: &arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    rows: Vec<&CommittedEventView>,
    is_sidecar: bool,
) -> garth::Result<()> {
    let session = client.session()?;
    let snapshot = response.map(|r| r.value()).transpose()?;
    // Exact frozen windows may reuse their already admitted capabilities.
    // A different local provider/grant or window requires fresh self reads.
    if response.is_none() && window.preview_only == Some(true) {
        accepted.preview_streams.insert(window.stream_ref.clone());
        return Ok(());
    }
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
                window_pages(client, response, &mut replica, window)
            })
            .await
            {
                Err(error) if error.is_stream_interruption() => {
                    accepted.stream_interruption.get_or_insert(error);
                    return Ok(());
                }
                other => other?,
            }
        }
    };
    let Some(pages) = pages else {
        accepted.preview_streams.insert(window.stream_ref.clone());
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
            accepted
                .stream_interruption
                .get_or_insert(garth::Error::StreamTailIncomplete {
                    stream_ref: window.stream_ref.clone(),
                });
            return Ok(());
        }
        return Err(protocol(
            "Account window differs from own Station continuous stream",
        ));
    }
    require_exact_claimed_rows(&rows, &scanned)?;
    if snapshot_window_basis(window).is_some() && rows.len() != scanned.len() {
        return Err(protocol(
            "Account snapshot tail differs from its original disclosed rows",
        ));
    }
    if window.preview_only == Some(true) {
        accepted
            .resolved_preview_streams
            .insert(window.stream_ref.clone());
    }
    accepted
        .own_replicas
        .insert(window.stream_ref.clone(), replica);
    accepted.own_windows.push((window.clone(), pages.len()));
    accepted.own_pages.extend(pages);

    Ok(())
}
