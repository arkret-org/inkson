use super::*;

/// Main entry point. Spawn this once per "session generation" — see the
/// module-level doc for what bumps the generation.
///
/// The engine returns when the generation moves past `start_generation`
/// (signal that a new engine should be spawned with the next number) or
/// when an unrecoverable error fires (auth-expired, missing config).
///
/// One attempt = one subscribed demand. A navigation that changes the account
/// filter cancels the run, and the next attempt resubscribes with the demand
/// that is current then; the durable cursor is unaffected, so nothing is
/// redelivered or skipped across the switch.
pub async fn run_sync_engine(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: SyncEngineContext,
) {
    let provider = AccountTransportProvider {
        session_generation: ctx.session.generation(),
        ctx: ctx.clone(),
        generation: generation.clone(),
        start_generation,
    };
    if !provider.is_active() {
        return;
    }
    ctx.state_store.write(|store| {
        store.restore_contact_remarks_from_retained_account_data(&ctx.account.authority);
    });
    ctx.projection_sink.sync_status(SyncStatusEvent::Connecting);
    let actor_id = arkret_sdk::ActorId::account(ctx.account.authority.clone());
    let device_id = match arkret_sdk::DeviceId::new(ctx.device_id.trim().to_owned()) {
        Ok(device_id) => device_id,
        Err(error) => {
            ctx.projection_sink.sync_status(SyncStatusEvent::Terminal {
                reason: format!("invalid device id: {error}"),
            });
            return;
        }
    };
    let mut backoff = garth::ReconnectScope::Account(&device_id).schedule();
    let mut terminal: Option<SyncStatusEvent> = None;
    let station_cas_projection = std::sync::Arc::new(tokio::sync::Mutex::new(
        garth::StationCasProjection::default(),
    ));

    let pending_device_pull = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut wakeups = crate::push::wakeup::Wakeups::subscribe();
    while provider.is_active() {
        let blocklist_catchup = ctx
            .state_store
            .read(LocalStateStore::begin_blocklist_catchup);
        let transport = match provider.provide().await {
            Ok(transport) => transport,
            Err(error) => {
                if !reconnect_after(&provider, &mut backoff, &error).await {
                    break;
                }
                continue;
            }
        };
        let request = provider.account_request();
        let selected_detail_invalidation_revision = request
            .filter
            .as_ref()
            .and_then(|filter| filter.realm_ids.as_ref())
            .and_then(|realms| realms.first())
            .map_or(0, |realm_id| {
                ctx.state_store
                    .read(|store| store.realm_detail_invalidation_revision(realm_id.as_str()))
            });
        let subscription =
            AccountSubscription::new(ctx.client_runtime.executor(), ctx.client_runtime.cursors());
        let projector = InksonAccountProjector {
            session_generation: ctx.session.generation(),
            blocklist_catchup,
            ctx: ctx.clone(),
            generation: generation.clone(),
            start_generation,
            request_filter: request.filter.clone(),
            selected_detail_invalidation_revision,
            control: subscription.control(),
            current_index: tokio::sync::Mutex::new(None),
            station_cas_projection: station_cas_projection.clone(),
            pending_device_pull: pending_device_pull.clone(),
            removal_schedule: std::sync::Mutex::new(RemovalSchedule::default()),
            private_subscription: Default::default(),
            read_cursor_baseline: Default::default(),
            recovery_history: tokio::sync::Mutex::new(None),
            transport,
        };
        let result = {
            let run = async {
                projector.prime_current_product_view().await;
                // A frame checkpoint can precede a failed device pull. Start a
                // new chain at the first unacknowledged row, never after the gap.
                if pending_device_pull.load(std::sync::atomic::Ordering::Relaxed) {
                    let api = TransportClient::from_http(
                        projector.transport.http().http().clone(),
                        crate::transport::RequestContext::new(ctx.token.get()),
                    );
                    crate::runtime::boxed_future_from(|| {
                        projector.process_device_queue(&api, None)
                    })
                    .await?;
                }
                subscription
                    .run(
                        &projector.transport,
                        &projector,
                        None,
                        actor_id.clone(),
                        device_id.clone(),
                        request,
                    )
                    .await
            };
            let maintenance = async {
                // Independent of subscription delivery and current-index compaction:
                // a slow or withheld original must not stall the Account cursor.
                let index = current_index_maintenance(&provider, &projector);
                let senders = async {
                    tokio::select! {
                        () = notification_senders::resolve_pending(&projector) => {},
                        () = wakeups.next_sync(&ctx.account.authority,device_id.as_str(),||ctx.state_store.read(|store|store.push_registration())) => {
                            // Let the owner stop at a safe checkpoint. Only the
                            // fenced subscription can resume the durable cursor.
                            projector.control.cancel();
                            std::future::pending::<()>().await;
                        }
                    }
                };
                let deposits = crate::runtime::boxed_future_from(|| {
                    maintain_root_deposits(&provider, &projector, &device_id)
                });
                let recovery = crate::runtime::boxed_future_from(|| async {
                    // Neither a slow stream replay nor a busy current index may
                    // stall the other maintenance path.
                    tokio::select! {
                        () = recover_streams(&provider, &projector) => {},
                        () = recheck_pending_removals(&provider, &projector) => {},
                    }
                });
                let retained =
                    crate::runtime::boxed_future_from(|| prepare_selected_history(&projector));
                futures_util::pin_mut!(index, senders, deposits, recovery, retained);
                let _ = futures_util::future::select(
                    futures_util::future::select(index, senders),
                    futures_util::future::select(
                        deposits,
                        futures_util::future::select(recovery, retained),
                    ),
                )
                .await;
            };
            futures_util::pin_mut!(run, maintenance);
            match futures_util::future::select(run, maintenance).await {
                futures_util::future::Either::Left((result, _)) => result,
                futures_util::future::Either::Right(((), _)) => {
                    if provider.is_active() {
                        backoff.reset();
                        continue;
                    }
                    break;
                }
            }
        };
        drop(projector);
        match result {
            Ok(garth::SubscriptionStopReason::Cancelled) => {
                backoff.reset();
                if !provider.is_active() {
                    break;
                }
            }
            Err(error) => {
                let class = garth::classify_error(&error);
                if class == garth::RunErrorClass::Unauthorized {
                    match provider.recover_unauthorized().await {
                        Ok(true) => {
                            backoff.reset();
                            continue;
                        }
                        Ok(false) => {
                            terminal = Some(SyncStatusEvent::NeedsSignIn {
                                reason: "session grant is no longer active".to_owned(),
                            });
                            break;
                        }
                        Err(refresh_error) => {
                            terminal = Some(SyncStatusEvent::Terminal {
                                reason: refresh_error.to_string(),
                            });
                            break;
                        }
                    }
                }
                if matches!(
                    class,
                    garth::RunErrorClass::InvalidConfiguration
                        | garth::RunErrorClass::ProtocolViolation
                ) {
                    terminal = Some(SyncStatusEvent::Terminal {
                        reason: error.to_string(),
                    });
                    break;
                }
                if !reconnect_after(&provider, &mut backoff, &error).await {
                    break;
                }
            }
        }
    }
    let Some(status) = sync_exit_status(provider.is_active(), terminal) else {
        return;
    };
    if let SyncStatusEvent::Terminal { reason } = &status {
        tracing::warn!(reason, "account subscription stopped at a terminal error");
    }
    ctx.projection_sink.sync_status(status);
}

pub(super) fn sync_exit_status(
    active: bool,
    terminal: Option<SyncStatusEvent>,
) -> Option<SyncStatusEvent> {
    // Cancellation and generation replacement are lifecycle transitions, not
    // evidence that the Station is offline. A retired run must not overwrite
    // the connection state owned by its replacement.
    active.then_some(terminal).flatten()
}

pub(super) async fn reconnect_after(
    provider: &AccountTransportProvider,
    backoff: &mut garth::RetrySchedule,
    error: &garth::Error,
) -> bool {
    if !provider.is_active() {
        return false;
    }
    let delay = backoff.next_delay_with_hint(error.reconnect_hint());
    let reason = error.to_string();
    provider
        .ctx
        .projection_sink
        .sync_status(SyncStatusEvent::Retryable {
            reason: reason.clone(),
        });
    tracing::warn!(
        reason,
        retry_delay_ms = delay.as_millis(),
        "account subscription interrupted; reconnecting"
    );
    crate::runtime_helpers::wait_for_reconnect(delay, || provider.is_active()).await
}

/// A failed or slow backup never holds the subscription or an outbound draft.
async fn maintain_root_deposits(
    provider: &AccountTransportProvider,
    projector: &InksonAccountProjector,
    device: &arkret_sdk::DeviceId,
) {
    let ctx = &projector.ctx;
    let account = &ctx.account.authority;
    let actor = arkret_sdk::ActorId::account(account.clone());
    let endpoint = arkret_sdk::EndpointId::Device {
        device_id: device.clone(),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let vault =
        garth::mls::content_roots::ContentRootVault::new(secure.as_ref(), &actor, &endpoint);
    let mut warned = std::collections::BTreeSet::new();
    let mut retry = 2;
    while provider.is_active() && projector.fence() {
        let pending = vault.pending_deposits().await;
        let mut failed = pending.is_err();
        let mut warnings = std::collections::BTreeSet::new();
        for reference in pending.unwrap_or_default() {
            if !provider.is_active() || !projector.fence() {
                return;
            }
            let mut coordinates = (String::from("?"), String::from("?"));
            let result: anyhow::Result<()> = async {
                let root = vault
                    .root(&reference)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("pending root unavailable"))?;
                coordinates = (
                    root.root_context
                        .effective_scope
                        .effective_scope_key()?
                        .to_owned(),
                    root.root_context.epoch.to_string(),
                );
                let api = TransportClient::from_http(
                    projector.transport.http().http().clone(),
                    crate::transport::RequestContext::new(ctx.token.get()),
                );
                crate::mls::account_recovery::ensure_content_root_backup(
                    &api,
                    secure.as_ref(),
                    account,
                    device,
                    &root,
                )
                .await?;
                vault.finish_deposit(&root).await?;
                Ok(())
            }
            .await;
            if result.is_err() {
                failed = true;
                warnings.insert(coordinates);
            }
        }
        if !provider.is_active() || !projector.fence() {
            return;
        }
        if failed && warnings.is_empty() {
            warnings.insert((String::from("?"), String::from("?")));
        }
        for (scope, epoch) in warnings.difference(&warned) {
            ctx.projection_sink
                .projection(ClientProjectionEvent::HistoryBackupPending {
                    scope: scope.clone(),
                    epoch: epoch.clone(),
                });
        }
        if !failed && !warned.is_empty() {
            ctx.projection_sink
                .projection(ClientProjectionEvent::HistoryBackupSynced);
        }
        warned = warnings;
        let delay = if failed { retry } else { 60 };
        retry = if failed { (retry * 2).min(300) } else { 2 };
        let timer = crate::runtime_helpers::sleep_for(Duration::from_secs(delay));
        let ready = crate::mls::content_roots::DEPOSIT_READY.notified();
        futures_util::pin_mut!(timer, ready);
        let _ = futures_util::future::select(timer, ready).await;
    }
}

/// Background compaction of the durable current index, paced by how much work
/// it reports still pending.
pub(super) async fn current_index_maintenance(
    provider: &AccountTransportProvider,
    projector: &InksonAccountProjector,
) {
    let mut idle_generation = None;
    let mut delay = Duration::from_secs(1);
    loop {
        crate::runtime_helpers::sleep_for(delay).await;
        // Navigation can change the demand while the old subscription is
        // idle. Fence it here instead of waiting for another server frame;
        // dropping the run lets the outer loop subscribe with the new filter.
        if !provider.is_active() || !projector.fence() {
            break;
        }
        let index = projector.current_index.lock().await.clone();
        let Some(index) = index else { continue };
        // Keep the navigation fence responsive without touching storage
        // again after an idle pass on the same committed generation.
        let generation = index.maintenance_generation();
        if generation.is_some() && generation == idle_generation {
            continue;
        }
        idle_generation = None;
        delay = match index.maintain().await {
            Ok(true) => Duration::from_millis(250),
            Ok(false) => {
                idle_generation = generation;
                Duration::from_secs(1)
            }
            Err(error) => {
                tracing::debug!(%error, "current index maintenance deferred");
                Duration::from_secs(5)
            }
        };
    }
}

pub(super) fn selected_account_filter(ctx: &SyncEngineContext) -> AccountFilter {
    let realm = ctx.selected_realm_id.get();
    let selected = arkret_sdk::RealmId::new(realm.trim().to_owned()).ok();
    // A Realm detail selector never implicitly subscribes to an owner's
    // private history. Add only the stream proven by the admitted creation.
    let stream_refs = selected.as_ref().and_then(|realm_id| {
        let private = ctx
            .state_store
            .read(|store| {
                store.private_stream_for_project(&ctx.account.authority, realm_id.as_str())
            })
            .ok()
            .flatten()?;
        let sidecar_id = arkret_sdk::RealmId::new(private).ok()?;
        Some(vec![
            arkret_sdk::StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            arkret_sdk::StreamRef::Realm {
                realm_id: sidecar_id,
            },
        ])
    });
    AccountFilter {
        realm_ids: Some(selected.into_iter().collect()),
        stream_refs,
        max_window_event_count: Some(20),
        lazy_load_members: Some(true),
        ..Default::default()
    }
}

/// Install the selected Realm's product view from the durable current index.
///
/// A current result is authority-signed: the Station computed it and named the
/// exact `StreamCommit` revision it holds at, so nothing here re-runs a reducer,
/// replays Event order, or reads a Cell projection. The rows are read in
/// bounded pages of the index the frame was just committed to and held only in
/// memory; account records carry no copy of them.
pub(super) async fn refresh_current_product_view(
    index: &crate::state::CurrentIndex,
    ctx: &SyncEngineContext,
) -> anyhow::Result<()> {
    let realm_id = ctx.selected_realm_id.get();
    if arkret_sdk::RealmId::new(realm_id.clone()).is_err() {
        let session_generation = ctx.session.generation();
        let guard = || -> anyhow::Result<()> {
            anyhow::ensure!(
                !ctx.effect.is_cancelled() && ctx.session.generation() == session_generation,
                "Realm security publication session changed"
            );
            Ok(())
        };
        publish_realm_security_view(index, &ctx.state_store, &ctx.account.authority, &guard)
            .await?;
        ctx.realm_live_epoch
            .update(|epoch| *epoch = epoch.wrapping_add(1));
        return Ok(());
    }
    let session_generation = ctx.session.generation();
    let guard = || -> anyhow::Result<()> {
        anyhow::ensure!(
            !ctx.effect.is_cancelled()
                && ctx.session.generation() == session_generation
                && ctx.selected_realm_id.get() == realm_id,
            "current product publication scope changed"
        );
        Ok(())
    };
    publish_current_product_view(
        index,
        &ctx.state_store,
        &ctx.account.authority,
        &realm_id,
        &guard,
    )
    .await?;
    guard()?;
    ctx.state_store
        .read(|store| store.historical_content_rosters.retained_ready.notify_one());
    ctx.realm_live_epoch
        .update(|epoch| *epoch = epoch.wrapping_add(1));
    Ok(())
}

/// The Account stream can install a new MLS cut while the Realm subscription
/// is reconnecting. Verify held roots against that cut off the cursor path.
/// No root is fetched or granted here. A failed read leaves the message pending.
async fn prepare_selected_history(projector: &InksonAccountProjector) {
    let ctx = &projector.ctx;
    let cache = ctx
        .state_store
        .read(|store| store.historical_content_rosters.clone());
    loop {
        cache.retained_ready.notified().await;
        if !projector.fence() {
            return;
        }
        let Ok(realm) = arkret_sdk::RealmId::new(ctx.selected_realm_id.get()) else {
            continue;
        };
        let Ok(source) = crate::transport::own_station_results::client_for_http(
            projector.transport.http().http(),
        )
        .await
        else {
            continue;
        };
        if !projector.fence() || ctx.selected_realm_id.get() != realm.as_str() {
            continue;
        }
        let before = cache.revision();
        if let Err(error) = crate::mls::historical_content::prepare_retained_realm(
            &source,
            &ctx.state_store,
            &realm,
        )
        .await
        {
            tracing::warn!(%error, "retained historical attribution remains pending");
        }
        // A paired owner can recover historical roots before admission as
        // a live leaf. Only use the authenticated private selection and its
        // own retained originals, without advancing the Account cursor.
        if projector.fence()
            && let Some(private) = projector
                .selected_private_stream()
                .and_then(|s| s.realm_id())
            && let Err(error) = crate::mls::historical_content::prepare_retained_realm(
                &source,
                &ctx.state_store,
                private,
            )
            .await
        {
            tracing::warn!(%error, "private historical attribution remains pending");
        }
        if cache.revision() != before
            && projector.fence()
            && ctx.selected_realm_id.get() == realm.as_str()
        {
            ctx.realm_live_epoch
                .update(|epoch| *epoch = epoch.wrapping_add(1));
        }
    }
}

/// Account and live current publish the same exact durable index rows.
pub(crate) async fn publish_current_product_view(
    index: &crate::state::CurrentIndex,
    state_store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    realm_id: &str,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage = "entered", "joint current product publication");
    // Freeze the local row versions and their progress with the existing
    // publication lease. Live service heads may advance while this read runs.
    guard()?;
    let mut cut = index.read_realm_cut(realm_id).await?;
    guard()?;
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(
        stage = "cut_read",
        cut_present = cut.complete,
        "joint current product publication"
    );
    let entries = std::mem::take(&mut cut.entries);
    let complete_cut = cut.complete;
    let read_generation = cut.generation;
    let realm_stream_position = cut.realm_stream_position;
    let since_join_floor = cut.since_join_floor;
    // Product summary persistence takes the same cross-process publication
    // lock. Release the read lease first and retain its exact generation fence.
    let read_grants = if complete_cut {
        match index
            .search_grant_cut(&arkret_sdk::RealmId::new(realm_id)?, read_generation)
            .await
        {
            Ok(grants) => Some(std::sync::Arc::new(grants)),
            Err(error) => {
                tracing::debug!(%error, "member plaintext grant inventory unavailable");
                None
            }
        }
    } else {
        None
    };
    drop(cut);
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(
        stage = "rows_read",
        entry_count = entries.len(),
        complete_cut,
        "joint current product publication"
    );
    let mut view =
        crate::current_projection::RealmCurrentView::new(realm_id, entries, complete_cut)?;
    view.realm_stream_position = realm_stream_position;
    view.since_join_floor = since_join_floor;
    guard()?;
    state_store.write(|store| {
        guard()?;
        if store.active_authority().as_ref() != Some(account) {
            anyhow::bail!("current product account changed");
        }
        if read_generation != store.current_generation() {
            anyhow::bail!("current product generation changed before publication");
        }
        store.install_product_view_with_read_grants(view, read_grants)
    })?;
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage = "installed", "joint current product publication");
    publish_realm_security_view(index, state_store, account, guard).await?;
    Ok(())
}

pub(super) async fn publish_realm_security_view(
    index: &crate::state::CurrentIndex,
    state_store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    guard()?;
    let realms = state_store.read(|store| {
        store
            .load()
            .realm_tree_projections
            .keys()
            .filter(|id| arkret_sdk::RealmId::new((*id).clone()).is_ok())
            .cloned()
            .collect::<Vec<_>>()
    });
    let (generation, states) = index.read_realm_mls_activations(account, &realms).await?;
    guard()?;
    state_store.write(|store| {
        guard()?;
        store.install_realm_security_view(account, generation, states)
    })?;
    Ok(())
}

/// Rows per bounded index read while installing the product view.
pub(super) fn scope_rotate_realm_ids(
    response: &AccountFrameStep,
    state_store: &LocalStateStore,
) -> Vec<String> {
    let mut realm_ids = response
        .step
        .realm_projections
        .iter()
        .filter(|(_, body)| realm_projection_is_durable(body))
        .map(|(realm_id, _)| realm_id.clone())
        .collect::<BTreeSet<_>>();
    realm_ids.extend(
        state_store
            .all_move_submissions()
            .into_iter()
            .filter(|record| {
                record.kind == "mls_member_remove"
                    && record.state == crate::state::MoveSubmissionState::PendingMlsBinding
            })
            .map(|record| record.realm_id),
    );
    realm_ids.into_iter().collect()
}

/// A peer's winning Commit can be installed after the last Account
/// notification. Revisit the selected Realm even on a quiet subscription.
async fn recheck_pending_removals(
    provider: &AccountTransportProvider,
    projector: &InksonAccountProjector,
) {
    while provider.is_active() {
        projector.recheck_installed_removal().await;
        crate::runtime_helpers::sleep_for(Duration::from_secs(5)).await;
    }
}

/// Replay quarantined streams independently of the Account subscription and cursor.
async fn recover_streams(provider: &AccountTransportProvider, projector: &InksonAccountProjector) {
    while provider.is_active() {
        recover_pending(projector, || provider.is_active()).await;
        crate::runtime_helpers::sleep_for(Duration::from_secs(5)).await;
    }
}

pub(super) async fn recover_pending(
    projector: &InksonAccountProjector,
    active: impl Fn() -> bool + Copy,
) {
    use futures_util::StreamExt as _;
    let store = &projector.ctx.state_store;
    let targets = store.read(|state| {
        state
            .isolated_heads()
            .into_iter()
            .filter(|head| !state.stream_frozen(&head.stream_ref))
            .collect::<Vec<_>>()
    });
    futures_util::stream::iter(targets)
        .for_each_concurrent(4, |target| async move {
            if !active() {
                return;
            }
            let replay = crate::realm_events_engine::recover_isolated_stream(
                projector.transport.http().http(),
                store,
                &target,
                projector.selected_private_stream(),
            );
            let timeout = crate::runtime_helpers::sleep_for(Duration::from_secs(30));
            futures_util::pin_mut!(replay, timeout);
            if !matches!(
                futures_util::future::select(replay, timeout).await,
                futures_util::future::Either::Left((Ok(()), _))
            ) {
                tracing::warn!("Stream replay remains pending");
            }
        })
        .await;
}
