use super::*;

impl EventSubmitter {
    pub(super) async fn retained_terminal_item(
        &self,
        outbound: &InksonOutboundEngine,
        event_id: &arkret_sdk::EventId,
    ) -> anyhow::Result<Option<garth::SendQueueItem>> {
        Ok(outbound.store().terminal_item(event_id).await?)
    }

    pub(super) fn update_outbound_projection(
        &self,
        outbound: &InksonOutboundEngine,
        update: impl FnOnce(&mut crate::state::LocalStateStore),
    ) {
        if let Some(handle) = &self.state_store {
            handle.write(|store| {
                let account = outbound.store().account_id();
                if account.is_none() || store.active_authority().as_ref() == account {
                    update(store);
                }
            });
        }
    }

    pub(super) fn settle_outbound_item(
        &self,
        outbound: &InksonOutboundEngine,
        item: &garth::SendQueueItem,
    ) {
        self.update_outbound_projection(outbound, |store| {
            reconcile_settled_outbound_item(store, item);
        });
    }

    pub(super) async fn run_post_accept(
        &self,
        post_accept: &PostAccept,
        item: &garth::SendQueueItem,
        commit: &arkret_wire::StreamCommit,
    ) -> anyhow::Result<()> {
        match post_accept {
            PostAccept::None => Ok(()),
            PostAccept::InstallMlsCommit {
                authority,
                device_id,
                authority_hints,
                state_store,
            } => {
                let committed_event = arkret_wire::CommittedEventFullView {
                    commit: commit.clone(),
                    event: queued_event(item).clone(),
                };
                let installed = crate::mls::runtime::install_accepted_transition(
                    &self.http,
                    state_store,
                    authority,
                    device_id,
                    &committed_event,
                    authority_hints,
                )
                .await
                .map_err(|error| {
                    anyhow::anyhow!("install the committed MLS transition: {error}")
                })?;
                if installed != crate::mls::runtime::MlsInstallOutcome::BaseEpochMissing {
                    self.outbound(OutboundLane::MlsCommit)?
                        .store()
                        .retire_mls_commit_checkpoint(&item.submission.event_id)
                        .await?;
                }
                Ok(())
            }
        }
    }

    /// Resume queued writes for this account without a new user send.
    ///
    /// The account runner calls this after it has rebuilt an authenticated
    /// client, so process and browser restarts eventually drain pending work.
    pub(crate) async fn drain_outbound(&self) -> anyhow::Result<usize> {
        self.drain_lane(OutboundLane::Standard).await
    }

    /// Re-enter the durable writer using the holder identifier saved before
    /// publication. A repeated press cannot consume a second sender counter.
    pub(crate) async fn resume_private_message(
        &self,
        frozen: &crate::sidecar::PendingSidecarSubmission,
    ) -> anyhow::Result<Option<EventSubmissionProgress>> {
        let outbound = self.outbound(OutboundLane::Standard)?;
        let Some(mut item) = outbound.snapshot().await?.items.into_iter().find(|item| {
            item.local_operation_id.as_deref() == Some(frozen.local_operation_id.as_str())
        }) else {
            return Ok(None);
        };
        let event = queued_event(&item);
        anyhow::ensure!(
            event.kind == arkret_sdk::EventKind::MessageCreate
                && event.actor_id.as_account_id() == Some(&frozen.controller_account_id)
                && event.scope_ref.realm_id() == Some(&frozen.sidecar_id)
                && self.authority()? == &frozen.controller_account_id,
            "Private operation belongs to another stream"
        );
        if !item.status.is_terminal() {
            let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
            anyhow::ensure!(
                fence.belongs_to_account(&frozen.controller_account_id),
                "Private operation belongs to another session"
            );
            self.drain_outbound().await?;
            // A drain can return before the frozen write's retry is due.
            // Observe the durable sender without owning the writer, polling H
            // or issuing another submission. A timeout preserves the journal.
            let mut remaining = 60;
            loop {
                fence.check()?;
                let settled = self
                    .retained_terminal_item(&outbound, item.event_id())
                    .await?;
                fence.check()?;
                if let Some(settled) = settled {
                    anyhow::ensure!(
                        settled.local_operation_id == item.local_operation_id
                            && queued_event(&settled) == queued_event(&item),
                        "Private operation changed during recovery"
                    );
                    item = settled;
                    break;
                }
                anyhow::ensure!(
                    remaining > 0,
                    "The original private request is still pending"
                );
                remaining -= 1;
                crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1)).await;
            }
        }
        if matches!(
            item.submission.state,
            garth::SubmissionState::Rejected { .. }
        ) {
            return Ok(None);
        }
        Ok(Some(settled_outbound_result(&item)?))
    }

    /// Explicitly resume one peer's original Consent write after a local
    /// failure. No current read, Event authoring or signing occurs here.
    pub(crate) async fn recover_pending_consent(
        &self,
        peer: &arkret_sdk::ConsentPeer,
    ) -> anyhow::Result<Option<EventSubmissionProgress>> {
        let authority = self.authority()?.clone();
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
        let device = arkret_sdk::DeviceId::new(
            fence
                .signer
                .device_id()
                .ok_or_else(|| anyhow::anyhow!("Consent recovery requires an active device"))?
                .to_owned(),
        )?;
        let mut writer = OutboundWriter::acquire().await;
        let outbound = self.outbound(OutboundLane::Standard)?;
        let check = || -> anyhow::Result<()> {
            fence.check()?;
            self.ensure_device_authoring_fence(&authority, &device, &fence.signer, epoch)?;
            anyhow::ensure!(
                self.state_store.is_some(),
                "Consent recovery requires the active account store"
            );
            anyhow::ensure!(
                outbound.store().account_id() == Some(&authority),
                "Consent recovery queue belongs to another Account"
            );
            if let Some(client) = self.http.own_station_result_client()? {
                anyhow::ensure!(
                    client.session()?.account_id() == &authority,
                    "Consent recovery HTTP session names another Account"
                );
            }
            Ok(())
        };
        check()?;
        let snapshot = outbound.snapshot().await?;
        let Some(event_id) =
            pending_consent_replacement_from_snapshot(&snapshot, self.authority()?, peer)?
        else {
            return Ok(None);
        };
        let original = snapshot
            .items
            .into_iter()
            .find(|item| item.event_id() == &event_id)
            .ok_or_else(|| anyhow::anyhow!("pending Consent original disappeared"))?;
        check()?;
        let now = crate::clock::now_utc();
        let retained = original.submission.clone();
        outbound
            .store()
            .mutate_outbound(|queue| {
                requeue_original_consent(queue, &authority, peer, &retained, now, check)
            })
            .await?;
        check()?;
        let pending = outbound
            .snapshot()
            .await?
            .items
            .into_iter()
            .find(|item| item.event_id() == &event_id)
            .ok_or_else(|| anyhow::anyhow!("pending Consent original disappeared"))?;
        let source = crate::transport::own_station_results::client_for_http(&self.http).await?;
        check()?;
        // An accepted historical original settles even after a device change;
        // recovery never tries to re-sign it with the replacement device.
        if let Some(settled) = outbound_recovery::recover_disclosed_event_item(
            &outbound, &authority, &source, &pending, &check,
        )
        .await?
        {
            check()?;
            self.settle_outbound_item(&outbound, &settled);
            return Ok(Some(settled_outbound_result(&settled)?));
        }
        check()?;
        let item = self
            .enqueue_and_drive_checked(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission: original.submission,
                    local_operation_id: event_id.to_string(),
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
                &check,
            )
            .await?;
        check()?;
        Ok(Some(settled_outbound_result(&item)?))
    }

    /// Resume queued `ak.mls.commit` submissions.
    ///
    /// Once authority acceptance is durable, merge the exact staged own
    /// Commit and recover leaf attribution from the signed historical roster.
    pub(crate) async fn drain_mls_outbound(&self) -> anyhow::Result<usize> {
        let completed = self.drain_lane(OutboundLane::MlsCommit).await?;
        crate::runtime::boxed_future_from(|| self.recover_committed_mls_outbound()).await?;
        Ok(completed)
    }

    pub(super) async fn recover_committed_mls_outbound(&self) -> anyhow::Result<()> {
        let _single_writer = outbound_submit_lock(OutboundLane::MlsCommit).lock().await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let trace = OutboundWriterTrace::acquired("recover_mls");
        let Some(state) = self.state_store.as_ref() else {
            return Ok(());
        };
        let Some(endpoint) = crate::secure_key_store::active_device_seed_scope() else {
            return Ok(());
        };
        anyhow::ensure!(
            &endpoint.authority == self.authority()?,
            "MLS recovery endpoint belongs to another Account"
        );
        let api = crate::transport::TransportClient::from_http(
            self.http.clone(),
            crate::transport::RequestContext::new(""),
        );
        let outbound = self.outbound(OutboundLane::MlsCommit)?;
        for item in outbound.store().retained_mls_items().await? {
            if item.is_definitively_rejected() {
                self.recover_rejected_mls_commit(queued_event(&item), state, &endpoint)
                    .await?;
                continue;
            }
            let garth::SubmissionState::Committed { commit, .. } = &item.submission.state else {
                continue;
            };
            let accepted = arkret_wire::CommittedEventFullView {
                commit: (**commit).clone(),
                event: queued_event(&item).clone(),
            };
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            trace.stage("installing");
            match crate::mls::runtime::install_recovered_outbound_commit(
                &api,
                state,
                &endpoint.authority,
                &endpoint.device_id,
                &accepted,
            )
            .await
            {
                Ok(
                    crate::mls::runtime::MlsInstallOutcome::Applied
                    | crate::mls::runtime::MlsInstallOutcome::AlreadyCurrent,
                ) => {
                    self.outbound(OutboundLane::MlsCommit)?
                        .store()
                        .retire_mls_commit_checkpoint(&accepted.event.event_id)
                        .await?;
                }
                Ok(crate::mls::runtime::MlsInstallOutcome::BaseEpochMissing) => {}
                Err(error) => {
                    tracing::warn!(event = %accepted.event.event_id, %error, "accepted outbound MLS Commit remains pending local installation")
                }
            }
        }
        Ok(())
    }

    /// A definitive rejection settles the original retry unit, but its staged
    /// provider state must also be released before a new transition can exist.
    /// Never restore a pre-authoring snapshot: it could rewind live ratchets.
    pub(super) async fn recover_rejected_mls_commit(
        &self,
        event: &arkret_sdk::Event,
        state: &crate::runtime::input::StateStoreHandle,
        endpoint: &crate::secure_key_store::ActiveDeviceSeedScope,
    ) -> anyhow::Result<()> {
        let payload: arkret_sdk::MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        let binding = payload.governance_binding();
        let vault = self.outbound(OutboundLane::MlsCommit)?;
        if vault
            .store()
            .mls_commit_checkpoint(&event.event_id)
            .await?
            .is_none()
        {
            return Ok(());
        }
        vault.store().begin_mls_rejection_cleanup(event).await?;
        let completed = state
            .read(|store| store.mls_rejection_cleared_checkpoint(&event.event_id))
            .is_some();
        let Some(local) = state.read(|store| {
            store.mls_checkpoint_for_scope_and_group(
                binding.effective_scope(),
                binding.mls_group_id().ok()?.as_str(),
            )
        }) else {
            return Ok(());
        };
        if local.epoch != binding.previous_epoch()
            || local.group_state_event_id.as_ref() != binding.base_group_state_ref()
        {
            if completed {
                self.retire_rejected_mls_checkpoint(event, state).await?;
            }
            return Ok(());
        }
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = crate::mls::runtime::load_device_checkpoint_secret(
            secure_store.as_ref(),
            &endpoint.authority,
            &endpoint.device_id,
        )
        .map_err(anyhow::Error::msg)?;
        let mut group = crate::mls::persistence::restore_envelope(&local, &secret, local.epoch)?;
        if !group.discard_rejected_own_commit(&payload.commit_envelope()?)? {
            if completed {
                self.retire_rejected_mls_checkpoint(event, state).await?;
            }
            return Ok(());
        }
        let mut salt = [0_u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|error| anyhow::anyhow!("MLS checkpoint salt: {error}"))?;
        let record = group.export_state_record()?;
        let mut checkpoint = local.binding().seal_now(
            &local.scope_key,
            &local.group_id,
            local.epoch,
            &serde_json::to_vec(&record)?,
            &secret,
            &salt,
        )?;
        checkpoint.epoch_started_at = local.epoch_started_at;
        checkpoint.app_messages_observed = local.app_messages_observed;
        let barrier = state.write(|store| {
            anyhow::ensure!(
                store
                    .mls_checkpoint_for_scope(binding.effective_scope())
                    .as_ref()
                    == Some(&local),
                "MLS checkpoint changed during rejected Commit recovery"
            );
            store
                .save_rejected_mls_checkpoint(
                    binding.effective_scope(),
                    checkpoint,
                    &event.event_id,
                )
                .map_err(anyhow::Error::msg)?;
            store.begin_durable_flush()
        })?;
        barrier.wait().await?;
        state.write(|store| store.mirror_durable_mls_checkpoint());
        self.retire_rejected_mls_checkpoint(event, state).await?;
        tracing::info!(event = %event.event_id, "released definitively rejected own MLS Commit without advancing the epoch");
        Ok(())
    }

    pub(super) async fn retire_rejected_mls_checkpoint(
        &self,
        event: &arkret_sdk::Event,
        state: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<()> {
        self.outbound(OutboundLane::MlsCommit)?
            .store()
            .retire_mls_commit_checkpoint(&event.event_id)
            .await?;
        let barrier = state.write(|store| {
            store.remove_mls_rejection_cleared(&event.event_id);
            store.begin_durable_flush()
        })?;
        barrier.wait().await?;
        Ok(())
    }

    pub(super) fn drain_lane(
        &self,
        lane: OutboundLane,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<usize>> + '_>> {
        crate::runtime::boxed_future_from(|| async move {
            let mut writer = outbound_submit_lock(lane).lock().await;
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            let trace = OutboundWriterTrace::acquired(match lane {
                OutboundLane::Standard => "drain_standard",
                OutboundLane::MlsCommit => "drain_mls",
            });
            let outbound = self.outbound(lane)?;
            let mut snapshot = outbound.snapshot().await?;
            // Also fence senders in other processes before reclaiming the lane.
            if snapshot
                .items
                .iter()
                .any(|item| item.status == SendQueueStatus::Forwarding)
            {
                outbound.store().recover_abandoned_claims().await?;
                snapshot = outbound.snapshot().await?;
            }
            if lane == OutboundLane::MlsCommit
                && snapshot.items.iter().any(|item| {
                    matches!(
                        item.status,
                        SendQueueStatus::Failed | SendQueueStatus::Cancelled
                    ) && queued_event(item).kind == arkret_sdk::EventKind::MlsCommit
                })
            {
                let now = crate::clock::now_utc();
                snapshot = outbound
                    .store()
                    .mutate_outbound(move |queue| {
                        for item in queue.snapshot().items {
                            if queued_event(&item).kind == arkret_sdk::EventKind::MlsCommit {
                                queue.retry_unknown(&item.submission.event_id, now)?;
                            }
                        }
                        Ok(queue.snapshot())
                    })
                    .await?;
            }
            if lane == OutboundLane::MlsCommit
                && let Some(state) = self.state_store.as_ref()
            {
                for item in &outbound.store().retained_mls_items().await? {
                    if is_unsettled(item.status) || item.status == SendQueueStatus::Committed {
                        crate::runtime::boxed_future_from(|| {
                            self.prepare_frozen_mls_checkpoint(
                                outbound.store(),
                                queued_event(item),
                                state,
                            )
                        })
                        .await?;
                    }
                }
            }
            // A previous task can be dropped after the queue durably records a
            // commit but before the caller updates its optimistic row. Replay that
            // join before draining active work.
            if self.state_store.is_some() {
                self.update_outbound_projection(&outbound, |store| {
                    if lane == OutboundLane::Standard {
                        recovery::recover(store, &snapshot);
                    } else {
                        for item in &snapshot.items {
                            reconcile_settled_outbound_item(store, item);
                        }
                    }
                });
            }
            // Projection and checkpoint recovery above also apply to terminal
            // items. A fully settled lane has nothing to authenticate or send.
            if !snapshot.items.iter().any(|item| is_unsettled(item.status)) {
                return Ok(0);
            }
            let authority_client =
                crate::runtime::boxed_future_from(|| self.authority_client()).await?;
            let mut completed = 0usize;
            loop {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                trace.stage("preparing");
                completed = completed.saturating_add(
                    crate::runtime::boxed_future_from(|| {
                        self.cancel_quarantined_creator_items(&outbound)
                    })
                    .await?,
                );
                completed = completed.saturating_add(
                    crate::runtime::boxed_future_from(|| {
                        self.recover_accepted_application_items(&outbound)
                    })
                    .await?,
                );
                let fence = crate::runtime::boxed_future_from(|| {
                    self.resolve_queue_generation_fence(&outbound)
                })
                .await?;
                completed = completed.saturating_add(
                    crate::runtime::boxed_future_from(|| {
                        self.quarantine_superseded_items(&outbound, &fence)
                    })
                    .await?,
                );
                let options = arkret_sdk::http_client::ClientRequestOptions::new();
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                trace.stage("submitting");
                match crate::runtime::boxed_future_from(|| {
                    outbound.submit_next_checked(
                        &authority_client,
                        &options,
                        |request| async move {
                            crate::runtime::boxed_future_from(|| {
                                self.ensure_creator_quarantine_replay_fence(&request)
                            })
                            .await
                            .map_err(|error| error.to_string())?;
                            crate::runtime::boxed_future_from(|| {
                                self.ensure_queued_application_send_gate(&request)
                            })
                            .await
                            .map_err(|error| error.to_string())?;
                            crate::runtime::boxed_future_from(|| {
                                self.verify_queued_publication(request)
                            })
                            .await
                            .map_err(|error| error.to_string())
                        },
                    )
                })
                .await
                .map_err(anyhow::Error::from)?
                {
                    OutboundEngineOutcome::Committed { item, .. }
                    | OutboundEngineOutcome::Rejected { item, .. }
                    | OutboundEngineOutcome::Failed { item, .. } => {
                        self.settle_outbound_item(&outbound, &item);
                        completed = completed.saturating_add(1);
                        // Let queued interactive sends run between background deliveries.
                        drop(writer);
                        writer = outbound_submit_lock(lane).lock().await;
                    }
                    OutboundEngineOutcome::Idle | OutboundEngineOutcome::Retry { .. } => {
                        return Ok(completed);
                    }
                }
            }
        })
    }
}
