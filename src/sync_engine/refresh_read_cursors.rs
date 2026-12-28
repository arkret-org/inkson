use super::*;

fn account_current_error(stage: &'static str, error: anyhow::Error) -> garth::Error {
    let classified = crate::state::current_index::current_stage_error(error);
    if matches!(classified, garth::Error::AuthorityCutBehind) {
        tracing::warn!(stage, "Account verification superseded before checkpoint");
    }
    classified
}

impl InksonAccountProjector {
    // Run only after the authenticated subscription is attached. Collect one
    // complete cut before exposing any row, then merge concurrent deliveries.
    pub(super) async fn refresh_read_cursors(&self) -> garth::Result<()> {
        if self
            .read_cursor_baseline
            .load(std::sync::atomic::Ordering::Acquire)
            && !self
                .ctx
                .state_store
                .read(|store| store.read_cursor_refresh_requested)
        {
            return Ok(());
        }
        let mut query = arkret_wire::cursor::PageQuery {
            cursor: None,
            limit: Some(200),
        };
        let mut markers = Vec::new();
        let mut previous = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut restarted = false;
        loop {
            if !self.fence() {
                return Ok(());
            }
            let page = match self
                .transport
                .http()
                .http()
                .read_cursor_list(None, &query)
                .await
            {
                Ok(page) => page,
                Err(error)
                    if !restarted
                        && query.cursor.is_some()
                        && error.error_code()
                            == Some(arkret_wire::ErrorCode::StreamResyncRequired) =>
                {
                    // Never splice two frozen cuts. Bound immediate retries if the
                    // service repeatedly expires pages before the cut is complete.
                    restarted = true;
                    query.cursor = None;
                    markers.clear();
                    previous = None;
                    seen.clear();
                    continue;
                }
                Err(error) => return Err(garth::Error::Http(error.to_string())),
            };
            for marker in page.markers {
                let key = marker
                    .sort_key()
                    .map_err(|error| garth::Error::Protocol(error.to_string()))?;
                if previous.as_ref().is_some_and(|last| last >= &key) {
                    return Err(garth::Error::Protocol("read cursor pages overlap".into()));
                }
                previous = Some(key);
                markers.push(marker);
            }
            let Some(cursor) = page.next_cursor else {
                break;
            };
            if !seen.insert(cursor.clone()) {
                return Err(garth::Error::Protocol("read cursor page cycle".into()));
            }
            query.cursor = Some(cursor);
        }
        if !self.fence() {
            return Ok(());
        }
        let actor = arkret_sdk::ActorId::account(self.ctx.account.authority.clone());
        self.ctx
            .state_store
            .write(|store| {
                store.verified_projection_transaction(|store| {
                    for marker in markers {
                        store
                            .apply_read_cursor_outcome((actor.clone(), marker))
                            .map_err(|error| error.to_string())?;
                    }
                    store.read_cursor_refresh_requested = false;
                    Ok(())
                })
            })
            .map_err(garth::Error::Protocol)?;
        self.read_cursor_baseline
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub(super) fn active(&self) -> bool {
        !self.ctx.effect.is_cancelled()
            && self.ctx.session.generation() == self.session_generation
            && self.generation.get() == self.start_generation
    }

    /// Stop the run when the session, the account, or the subscribed demand is
    /// no longer the one this run belongs to.
    pub(super) fn fence(&self) -> bool {
        if !self.active()
            || self.request_filter != Some(selected_account_filter(&self.ctx))
            || !self
                .ctx
                .state_store
                .read(|store| store.active_authority() == Some(self.ctx.account.authority.clone()))
        {
            self.control.cancel();
            return false;
        }
        true
    }

    /// Install the selected Realm's product view from what the durable index
    /// already holds, before the first frame of this run arrives. A reload or a
    /// Realm switch thereby shows the committed current rows at once instead of
    /// waiting for the Station to send a delta.
    pub(super) async fn prime_current_product_view(&self) {
        let index = match self.current_index().await {
            Ok(index) => index,
            Err(error) => {
                tracing::debug!(%error, "current index is not available for the product view yet");
                return;
            }
        };
        if let Err(error) = refresh_current_product_view(&index, &self.ctx).await {
            tracing::warn!(%error, "current product view remains pending");
        }
    }

    pub(super) async fn current_index(&self) -> garth::Result<crate::state::CurrentIndex> {
        let mut cached = self.current_index.lock().await;
        let location = self
            .ctx
            .state_store
            .read(LocalStateStore::current_index_location);
        let index = match cached.as_ref() {
            Some(index) => index.clone(),
            None => crate::state::CurrentIndex::open_committed(
                &self.ctx.account.authority,
                location,
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
            )
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?,
        };
        let generation = self
            .ctx
            .state_store
            .read(LocalStateStore::current_generation);
        if index.is_poisoned() {
            self.confirm_current_pointer_durable(&index, generation)
                .await?;
        }
        if self
            .ctx
            .state_store
            .read(LocalStateStore::current_reset_required)
        {
            self.reset_account_context().await?;
        }
        *cached = Some(index.clone());
        Ok(index)
    }

    pub(super) async fn confirm_current_pointer_durable(
        &self,
        index: &crate::state::CurrentIndex,
        generation: u64,
    ) -> garth::Result<()> {
        let barrier = self
            .ctx
            .state_store
            .read(|store| -> anyhow::Result<_> {
                anyhow::ensure!(
                    store.active_authority() == Some(self.ctx.account.authority.clone())
                        && store.current_generation() == generation,
                    "account changed before confirming current pointer"
                );
                store.begin_durable_flush()
            })
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        barrier
            .wait()
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        index
            .confirm_durable_pointer(generation)
            .map_err(|error| garth::Error::Protocol(error.to_string()))
    }

    pub(super) async fn rollback_current_pointer(
        &self,
        index: &crate::state::CurrentIndex,
        generation: u64,
    ) -> garth::Result<()> {
        index.poison();
        let restored = self.ctx.state_store.write(|store| {
            if store.active_authority() != Some(self.ctx.account.authority.clone()) {
                return false;
            }
            store.batch(|store| store.abort_account_demand_frame(generation));
            true
        });
        if !restored {
            return Err(garth::Error::Protocol(
                "account changed during current rollback".into(),
            ));
        }
        self.confirm_current_pointer_durable(index, generation)
            .await
    }

    /// Answer a `resync_required` control frame: the durable baseline and the
    /// resume cursor are both dropped so the next attempt starts a fresh
    /// catch-up. The subscription driver clears its own cursor for the same
    /// frame, so the two never disagree.
    pub(super) async fn reset_account_context(&self) -> garth::Result<()> {
        self.invalidate_sidecar_access().await?;
        let location = self
            .ctx
            .state_store
            .read(LocalStateStore::current_index_location);
        let index = crate::state::CurrentIndex::open_committed(
            &self.ctx.account.authority,
            location,
            || {
                Ok(self
                    .ctx
                    .state_store
                    .read(LocalStateStore::current_generation))
            },
        )
        .await
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let reset_frame: AccountSubscribeFrame =
            serde_json::from_value(serde_json::json!({"kind":"resync_required"}))
                .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let mut stage = index
            .stage_committed_frame_with_snapshots(
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
                &reset_frame,
                &Default::default(),
                &Default::default(),
                None,
                None,
            )
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let generation = stage.previous_generation();
        stage.arm_account_commit();
        self.ctx.state_store.write(|store| -> garth::Result<()> {
            if store.active_authority() != Some(self.ctx.account.authority.clone()) {
                return Err(garth::Error::Protocol(
                    "account changed during current reset".into(),
                ));
            }
            store.batch(|store| {
                store.reset_account_demand_progress();
                store.set_current_generation(stage.generation());
                store.set_current_reset_required(false);
                store.clear_sync_cursor();
                let _ = store.save_sync_demand_filter(None);
            });
            Ok(())
        })?;
        if let Err(error) =
            await_account_state_durable(&self.ctx, "account cursor and baseline reset").await
        {
            self.rollback_current_pointer(&index, generation).await?;
            return Err(garth::Error::Protocol(error.to_string()));
        }
        stage.finish();
        Ok(())
    }

    /// Run the batch through Garth's single Station-CAS revision authority
    /// before any Inkson product reducer observes it. A rollback, same-revision
    /// conflict, or broken baseline generation clears the durable cursor and
    /// account baseline together; reconnect then requests a fresh initial
    /// snapshot. Inkson deliberately does not duplicate those revision rules.
    pub(super) async fn validate_station_cas_batch(
        &self,
        batch: &AccountSubscribeBatch,
    ) -> garth::Result<()> {
        let mut projection = self.station_cas_projection.lock().await;
        if batch
            .frames
            .iter()
            .any(|frame| frame.kind == AccountSubscribeFrameKind::ResyncRequired)
        {
            projection.reset_for_initial_sync();
            return Ok(());
        }
        let mut staged = projection.clone();
        for frame in &batch.frames {
            if let Err(error) = staged.apply_frame(frame) {
                projection.reset_for_initial_sync();
                drop(projection);
                self.reset_account_context().await?;
                return Err(garth::Error::Http(format!(
                    "Station-CAS integrity reset: {error}"
                )));
            }
        }
        *projection = staged;
        Ok(())
    }

    /// Durably fold one frame, then run the product work that is allowed to
    /// fail without un-committing it.
    pub(super) async fn project_frame(
        &self,
        frame: &AccountSubscribeFrame,
        cursor: &str,
        verified: &crate::realm_events_engine::VerifiedAccountFrame,
        next_checkpoint: Option<&(garth::CursorScope, garth::AccountCursorCheckpoint)>,
        publish_private: bool,
    ) -> garth::Result<()> {
        if frame.kind == AccountSubscribeFrameKind::ResyncRequired {
            return self.reset_account_context().await;
        }
        if !self.fence() {
            return Ok(());
        }
        // Preview rows stay display-only. Current requires a verified baseline
        // or an authenticated continuous extension of that baseline.
        let frame = &verified.product_frame(frame);
        if !verified.isolated_streams().is_empty() {
            tracing::info!(
                streams = verified.isolated_streams().len(),
                "Interrupted streams remain isolated until their target commits are verified"
            );
        }
        let current_index = self.current_index().await?;
        let mut current_stage = current_index
            .stage_committed_frame_with_snapshots(
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
                frame,
                &verified.isolated_streams(),
                verified.current_snapshots(),
                Some(&|| {
                    self.ctx
                        .state_store
                        .read(|store| store.account_scope_resets(frame))
                }),
                Some(verified),
            )
            .await
            .map_err(|error| account_current_error("stage_frame", error))?;
        let previous_generation = current_stage.previous_generation();
        let response = AccountFrameStep::new(
            current_stage
                .filtered_frame()
                .map_err(|error| account_current_error("filtered_frame", error))?
                .clone(),
            cursor.to_owned(),
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        if !self.fence() {
            return Ok(());
        }
        self.ctx
            .state_store
            .write(|store| -> anyhow::Result<()> {
                verified.require_current_own_checkpoints(store, false)?;
                for snapshot in verified.private_snapshots.values() {
                    store.require_sidecar_current_not_superseded(snapshot.snapshot())?;
                }
                Ok(())
            })
            .map_err(|error| account_current_error("verify_checkpoint", error))?;
        current_stage.arm_account_commit();
        let local_account = self.ctx.account.authority.clone();
        let mut journal_failure = None;
        let installed = self.ctx.state_store.write(|store| {
            verified.project_transaction(store, |store| {
                verified
                    .check_session()
                    .map_err(|error| error.to_string())?;
                for page in verified.own_pages() {
                    store.ingest_verified_message_history(page)?;
                    crate::identity::agent_signer_evidence::index_verified_committed_page(
                        store, page,
                    )?;
                }
                verified.stage_own_checkpoints(store)?;
                if frame.kind == arkret_sdk::sync::AccountSubscribeFrameKind::ResyncRequired {
                    store.invalidate_sidecar_current(None);
                }
                for (realm, role) in verified.genesis_roles() {
                    store.save_realm_collaboration_role(realm.clone(), *role);
                }
                for snapshot in verified.private_snapshots.values() {
                    // Retain the highest observed signed cut even when its
                    // history is pending. Private fold remains fail-closed
                    // until the exact prefix is complete; no older cut can
                    // replace this watermark during recovery.
                    store.install_verified_sidecar_current(snapshot)?;
                }
                let staged = store
                    .prepare_account_demand_frame(
                        current_stage
                            .filtered_frame()
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?;
                let effects =
                    apply_account_frame_payload(store, &response, &self.ctx).map_err(|error| {
                        let detail = format!("{error:#}");
                        journal_failure = error.downcast::<RecipientJournalError>().ok();
                        detail
                    })?;
                if changed_device_accounts(&response.device_lists()).contains(&local_account) {
                    store.set_local_device_refresh_pending(true);
                }
                store
                    .finish_account_demand_frame(&staged)
                    .map_err(|error| error.to_string())?;
                store.set_current_generation(current_stage.generation());
                store
                    .save_sync_demand_filter(self.request_filter.clone())
                    .map_err(|error| error.to_string())?;
                if let Some((scope, checkpoint)) = next_checkpoint {
                    store
                        .save_account_checkpoint(scope, checkpoint.clone())
                        .map_err(|error| error.to_string())?;
                }
                Ok(effects)
            })
        });
        let (theme, changed) = match installed {
            Ok(effects) => effects,
            Err(error) => {
                // The synchronous transaction restored the previous account.
                // Re-prove its durable root before disarming this publication;
                // a failed or ambiguous confirmation still poisons it on Drop.
                self.confirm_current_pointer_durable(&current_index, previous_generation)
                    .await?;
                if let Some(failure) = journal_failure {
                    return Err(self.delivery_failure(failure));
                }
                return Err(garth::Error::Protocol(error.to_string()));
            }
        };
        if let Err(error) = await_account_state_durable(&self.ctx, "account frame").await {
            self.rollback_current_pointer(&current_index, previous_generation)
                .await?;
            return Err(garth::Error::Storage(error.to_string()));
        }
        current_stage.finish();
        if !self.active() {
            return Ok(());
        }
        if let Err(error) = refresh_current_product_view(&current_index, &self.ctx).await {
            // The authoritative current transaction is already durable. Product
            // cache failure must not turn it into an uncommitted frame.
            tracing::warn!(%error, "current product view remains pending");
        }
        if publish_private
            && let Some(entry) = frame.sidecar_windows.iter().flatten().next()
            && self.fence()
        {
            self.ctx.state_store.write(|store| {
                // An empty or preview window can refresh only an independently
                // installed complete cut at the identical private head.
                let window = &entry.window;
                let Some(id) = window.stream_ref.realm_id().map(|id| id.as_str()) else {
                    return;
                };
                if let Ok((snapshot, _)) = store.verified_sidecar_inputs(id)
                    && matches!(snapshot.visible_stream_heads.as_slice(), [head]
                        if head.stream_ref == window.stream_ref
                        && head.commit_id == window.head_commit_ref
                        && head.stream_position.checked_add(1) == Some(window.next_position))
                {
                    store.publish_private_stream(
                        id,
                        window.next_position,
                        &local_account,
                        &self.private_subscription,
                    );
                }
            });
        }
        if publish_private
            || changed
            || frame.realm_list.is_some()
            || frame.realm_list_changes.is_some()
        {
            self.ctx
                .realm_live_epoch
                .update(|epoch| *epoch = epoch.wrapping_add(1));
        }
        if let Some(value) = theme {
            self.ctx
                .projection_sink
                .projection(ClientProjectionEvent::Theme { value });
        }
        self.ctx
            .projection_sink
            .sync_status(SyncStatusEvent::Online);
        refresh_projection_events_from_sync_response(&response, &self.ctx);
        invalidate_projected_device_directories(&response, &self.ctx);
        self.ctx
            .projection_sink
            .projection(ClientProjectionEvent::CursorCheckpoint {
                scope: "account".into(),
                cursor: cursor.to_owned(),
            });
        self.post_commit(&response).await
    }
}
