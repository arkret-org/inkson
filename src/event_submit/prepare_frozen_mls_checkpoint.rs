use super::*;

impl EventSubmitter {
    pub(super) async fn prepare_frozen_mls_checkpoint(
        &self,
        vault: &InksonOutboundStore,
        event: &arkret_sdk::Event,
        state: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<()> {
        let Some(checkpoint) = vault.mls_commit_checkpoint(&event.event_id).await? else {
            return Ok(());
        };
        let payload: arkret_sdk::MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        let binding = payload.governance_binding();
        let local = state
            .read(|store| store.mls_checkpoint_for_scope(binding.effective_scope()))
            .ok_or_else(|| anyhow::anyhow!("MLS retry has no installed private base"))?;
        if local.epoch >= binding.next_epoch() && local.group_state_event_id.is_some() {
            return Ok(());
        }
        anyhow::ensure!(
            local.epoch == binding.previous_epoch()
                && local.group_id == checkpoint.group_id
                && local.group_state_event_id.as_ref() == binding.base_group_state_ref(),
            "MLS retry private base differs from its original signed unit"
        );
        let endpoint = crate::secure_key_store::active_device_seed_scope()
            .ok_or_else(|| anyhow::anyhow!("MLS retry requires the original endpoint"))?;
        anyhow::ensure!(
            &endpoint.authority == self.authority()?,
            "MLS retry endpoint belongs to another Account"
        );
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = crate::mls::runtime::load_device_checkpoint_secret(
            secure.as_ref(),
            &endpoint.authority,
            &endpoint.device_id,
        )?;
        let group = crate::mls::persistence::restore_envelope(&local, &secret, local.epoch)?;
        let frozen: arkret_models_crypto::MlsGroupStateRecord = serde_json::from_slice(
            &garth::mls::checkpoint::decrypt_envelope(&checkpoint, &secret)?,
        )?;
        let resumed =
            group.resume_frozen_pending_commit(&frozen, &payload.commit_envelope()?, binding)?;
        let material_fence = crate::transport::auth::AuthoringSessionFence::capture()?;
        let record = resumed.export_state_record()?;
        let mut salt = [0_u8; 16];
        getrandom::fill(&mut salt)?;
        let mut checkpoint = garth::mls::checkpoint::encrypt_state(
            &checkpoint.scope_key,
            &record.group_id,
            record.epoch,
            &serde_json::to_vec(&record)?,
            &secret,
            &salt,
        );
        checkpoint.group_state_event_id = local.group_state_event_id.clone();
        checkpoint.admission_epoch = local.admission_epoch;
        checkpoint.epoch_started_at = local.epoch_started_at;
        checkpoint.app_messages_observed = local.app_messages_observed;
        let barrier = state.write(|store| {
            material_fence.check()?;
            anyhow::ensure!(
                store
                    .mls_checkpoint_for_scope(binding.effective_scope())
                    .as_ref()
                    == Some(&local),
                "MLS checkpoint changed while preparing the frozen Commit"
            );
            store
                .save_mls_checkpoint_for_scope(binding.effective_scope(), checkpoint)
                .map_err(anyhow::Error::msg)?;
            store.begin_durable_flush()
        })?;
        barrier.wait().await?;
        Ok(())
    }

    /// Whether this holder already owns an unfinished MLS commit submission
    /// for the Realm. A queued commit freezes one epoch transition and its
    /// Welcome deliveries as one atomic unit; authoring another membership
    /// change while it waits would consume a second one-time KeyPackage and
    /// race the predecessor epoch.
    pub(crate) async fn has_pending_mls_admission_for_realm(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<bool> {
        let snapshot = self.outbound(OutboundLane::MlsCommit)?.snapshot().await?;
        Ok(pending_mls_commit_for_realm_from_snapshot(
            &snapshot,
            realm_id,
            |event| {
                self.state_store.as_ref().is_some_and(|state| {
                    state.read(|store| {
                        let Ok(payload) = serde_json::from_value::<arkret_sdk::MlsCommitPayload>(
                            Value::Object(event.payload.clone().into_iter().collect()),
                        ) else {
                            return false;
                        };
                        let binding = payload.governance_binding();
                        let Ok(group_id) = binding.mls_group_id() else {
                            return false;
                        };
                        store
                            .mls_checkpoint_for_scope_and_group(
                                binding.effective_scope(),
                                group_id.as_str(),
                            )
                            .is_some_and(|checkpoint| {
                                checkpoint.epoch >= binding.next_epoch()
                                    && checkpoint.group_state_event_id.is_some()
                            })
                    })
                })
            },
        ))
    }

    /// Whether the standard lane already owns an `ak.mls.genesis` attempt for
    /// this Realm that is active or already committed. Treating the window
    /// between commit and local projection as absence would author a second
    /// activation.
    pub(crate) async fn has_durable_mls_genesis_for_realm(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<bool> {
        let snapshot = self.outbound(OutboundLane::Standard)?.snapshot().await?;
        Ok(durable_mls_genesis_for_realm_from_snapshot(
            &snapshot, realm_id,
        ))
    }

    // ----------------------------------------------------------- queue drive

    /// Resolve the replay fence for every unsettled item in one drain pass.
    ///
    /// garth's engine has no fence hook, so the host resolves the decisions
    /// itself and withdraws the quarantined items before anything is
    /// forwarded.
    pub(super) async fn resolve_queue_generation_fence(
        &self,
        outbound: &InksonOutboundEngine,
    ) -> anyhow::Result<ResolvedQueueGenerationFence> {
        let mut decisions = BTreeMap::new();
        for item in outbound.store().unsettled_items().await? {
            decisions.insert(
                item.event_id().clone(),
                match item.request() {
                    arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
                        let mut decision = GenerationFenceDecision::Current;
                        for submission in &unit.events {
                            let candidate = queued_event_generation_decision(&submission.event)?;
                            if candidate != GenerationFenceDecision::Current {
                                decision = candidate;
                                break;
                            }
                        }
                        decision
                    }
                    arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                        let mut decision = GenerationFenceDecision::Current;
                        for submission in &unit.events {
                            let candidate = queued_event_generation_decision(&submission.event)?;
                            if candidate != GenerationFenceDecision::Current {
                                decision = candidate;
                                break;
                            }
                        }
                        decision
                    }
                    _ => queued_event_generation_decision(queued_event(&item))?,
                },
            );
        }
        Ok(ResolvedQueueGenerationFence::new(decisions))
    }

    /// The creator record lives in the standard vault. MLS control items
    /// in the other lane must re-read that same terminal fence before retry.
    pub(super) async fn cancel_quarantined_creator_items(
        &self,
        outbound: &InksonOutboundEngine,
    ) -> anyhow::Result<usize> {
        let standard = self.outbound(OutboundLane::Standard)?.store().clone();
        let owner = arkret_sdk::ActorId::account(self.authority()?.clone());
        let mut stopped = 0;
        for item in outbound.store().unsettled_items().await? {
            let event = queued_event(&item);
            if standard
                .creator_record(&owner, &event.scope_ref)
                .await?
                .is_some_and(|record| record.quarantine_diagnostic().is_some())
                && outbound.cancel(item.event_id().clone()).await?
            {
                stopped += 1;
            }
        }
        Ok(stopped)
    }

    pub(super) async fn ensure_creator_quarantine_replay_fence(
        &self,
        request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    ) -> anyhow::Result<()> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        let events: Vec<&arkret_sdk::Event> = match request {
            SelfAuthoritySubmitRequestBody::Event(value) => vec![&value.event],
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => vec![&value.commit_event],
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(value) => {
                value.events.iter().map(|event| &event.event).collect()
            }
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(value) => {
                value.events.iter().map(|event| &event.event).collect()
            }

            SelfAuthoritySubmitRequestBody::MembershipCompensation(value) => {
                vec![&value.event_submission.event]
            }
        };
        let standard = self.outbound(OutboundLane::Standard)?.store().clone();
        for event in events {
            standard
                .ensure_creator_automatic_replay_allowed(&event.scope_ref)
                .await?;
        }
        Ok(())
    }

    /// Withdraw every quarantined item so the engine never forwards it.
    pub(super) async fn quarantine_superseded_items(
        &self,
        outbound: &InksonOutboundEngine,
        fence: &ResolvedQueueGenerationFence,
    ) -> anyhow::Result<usize> {
        let mut quarantined = 0usize;
        for item in outbound.store().unsettled_items().await? {
            if item.status != SendQueueStatus::Queued {
                continue;
            }
            let GenerationFenceDecision::Quarantine { reason } = fence.evaluate(&item)? else {
                continue;
            };
            tracing::warn!(
                event_id = %item.event_id(),
                %reason,
                "durable outbound item quarantined by the authoring-generation fence"
            );
            if outbound.cancel(item.event_id().clone()).await? {
                quarantined = quarantined.saturating_add(1);
            }
        }
        Ok(quarantined)
    }

    /// Enqueue one frozen submission and drive the queue until this item has
    /// Persist frozen bytes and their holder-local identity without forwarding.
    pub(super) async fn persist_queued_write(
        &self,
        write: &QueuedWrite,
        outbound: &InksonOutboundEngine,
    ) -> anyhow::Result<Option<garth::SendQueueItem>> {
        self.persist_queued_write_checked(write, outbound, &|| Ok(()))
            .await
    }

    pub(super) async fn persist_queued_write_checked(
        &self,
        write: &QueuedWrite,
        outbound: &InksonOutboundEngine,
        check: &(impl Fn() -> anyhow::Result<()> + garth::MaybeSendSync),
    ) -> anyhow::Result<Option<garth::SendQueueItem>> {
        check()?;
        let event_id = &write.submission.event_id;
        let event = write.submission.primary_event();
        // Chat may freeze before acquiring the foreground writer. Compare and
        // install under the same vault mutation as every other enqueue owner.
        use garth::OutboundQueueStore;
        let (owner, existing) = outbound
            .store()
            .mutate_outbound(|queue| {
                check().map_err(|error| garth::Error::Protocol(error.to_string()))?;
                if let Some(item) = queue.get(event_id) {
                    ensure_exact_queued_request(&item.submission, &write.submission)
                        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
                    let owner = item
                        .local_operation_id
                        .as_deref()
                        .unwrap_or(&write.local_operation_id);
                    if write.local_operation_id != event_id.as_str()
                        && write.local_operation_id != owner
                    {
                        return Err(garth::Error::Protocol(
                            "this frozen Event belongs to another local operation".into(),
                        ));
                    }
                    Ok((
                        owner.to_owned(),
                        item.status.is_terminal().then(|| item.clone()),
                    ))
                } else {
                    queue.enqueue_with_local_operation(
                        write.submission.clone(),
                        crate::clock::now_utc(),
                        (write.local_operation_id != event_id.as_str())
                            .then(|| write.local_operation_id.clone()),
                    )?;
                    Ok((write.local_operation_id.clone(), None))
                }
            })
            .await?;
        check()?;
        self.update_outbound_projection(outbound, |store| {
            record_queued_operation_identity(store, &owner, event);
        });
        if let Some(item) = existing {
            self.settle_outbound_item(outbound, &item);
            return Ok(Some(item));
        }

        // A concurrent drain may have settled the item between durable enqueue
        // and the holder-local identity join. Reconcile that answer as well.
        let settled = self.retained_terminal_item(outbound, event_id).await?;
        check()?;
        if let Some(item) = settled.as_ref() {
            self.settle_outbound_item(outbound, item);
        }
        Ok(settled)
    }

    pub(super) async fn enqueue_and_drive(
        &self,
        writer: &mut OutboundWriter,
        write: QueuedWrite,
    ) -> anyhow::Result<garth::SendQueueItem> {
        self.enqueue_and_drive_checked(writer, write, || Ok(()))
            .await
    }

    pub(super) async fn enqueue_and_drive_checked(
        &self,
        writer: &mut OutboundWriter,
        write: QueuedWrite,
        check: impl Fn() -> anyhow::Result<()> + garth::MaybeSendSync,
    ) -> anyhow::Result<garth::SendQueueItem> {
        check()?;
        let outbound = self.outbound(write.lane)?;
        if let Some(item) = self
            .persist_queued_write_checked(&write, &outbound, &check)
            .await?
        {
            check()?;
            return Ok(item);
        }
        self.drive_retained_write(writer, write, outbound, check)
            .await
    }

    pub(super) async fn drive_retained_write(
        &self,
        writer: &mut OutboundWriter,
        write: QueuedWrite,
        outbound: InksonOutboundEngine,
        check: impl Fn() -> anyhow::Result<()> + garth::MaybeSendSync,
    ) -> anyhow::Result<garth::SendQueueItem> {
        let QueuedWrite {
            submission,
            local_operation_id,
            post_accept,
            retry_scope,
            ..
        } = write;
        let event_id = submission.event_id;

        self.cancel_quarantined_creator_items(&outbound).await?;
        check()?;
        let options =
            arkret_sdk::http_client::ClientRequestOptions::new().request_id(event_id.to_string());
        let retry_started = web_time::Instant::now();
        let mut interactive_retries = 0_u8;
        loop {
            check()?;
            self.recover_accepted_application_items_checked(&outbound, &check)
                .await?;
            check()?;
            let fence = self.resolve_queue_generation_fence(&outbound).await?;
            check()?;
            self.quarantine_superseded_items(&outbound, &fence).await?;
            check()?;
            // Each attempt needs a live consumption context. A retired context
            // cannot consume a late outcome, but the queue retains the exact
            // original request for reconciliation through a fresh context.
            let authority_client = self.authority_client().await?;
            check()?;
            let replay_store = outbound.store().clone();
            let check_send = &check;
            let delay = match outbound
                .submit_next_checked(&authority_client, &options, |request| async move {
                    check_send().map_err(|error| error.to_string())?;
                    crate::runtime::boxed_future_from(|| {
                        self.ensure_creator_quarantine_replay_fence(&request)
                    })
                    .await
                    .map_err(|error| error.to_string())?;
                    if let Some(decision) = crate::runtime::boxed_future_from(|| {
                        self.ensure_creator_genesis_replay_gate(&request)
                    })
                    .await
                    .map_err(|error| error.to_string())?
                    {
                        replay_store
                            .remember_creator_absence_guarded(
                                (decision.0, decision.1),
                                Some(decision.2),
                            )
                            .map_err(|error| error.to_string())?;
                    }
                    crate::runtime::boxed_future_from(|| {
                        self.ensure_queued_application_send_gate(&request)
                    })
                    .await
                    .map_err(|error| error.to_string())?;
                    check_send().map_err(|error| error.to_string())?;
                    crate::runtime::boxed_future_from(|| self.verify_queued_publication(request))
                        .await
                        .map_err(|error| error.to_string())
                })
                .await
                .map_err(anyhow::Error::from)?
            {
                OutboundEngineOutcome::Committed { item, commit }
                    if item.event_id() == &event_id =>
                {
                    check()?;
                    self.run_post_accept(&post_accept, &item, &commit).await?;
                    check()?;
                    self.settle_outbound_item(&outbound, &item);
                    return Ok(*item);
                }
                OutboundEngineOutcome::Rejected { item, .. } if item.event_id() == &event_id => {
                    check()?;
                    self.settle_outbound_item(&outbound, &item);
                    return Ok(*item);
                }
                OutboundEngineOutcome::Failed {
                    item,
                    error,
                    problem,
                    retry_after,
                } if item.event_id() == &event_id => {
                    check()?;
                    self.settle_outbound_item(&outbound, &item);
                    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                    if let Some(problem) = problem.as_ref() {
                        let wire_code = problem
                            .error_code()
                            .map(|code| code.as_str())
                            .unwrap_or("unregistered");
                        let reason_code = problem
                            .extensions
                            .get("reason_code")
                            .and_then(serde_json::Value::as_str)
                            .filter(|value| arkret_sdk::ReasonCode::is_registered(value))
                            .unwrap_or("unregistered");
                        tracing::warn!(
                            http_status = problem.status,
                            wire_code,
                            reason_code,
                            "ordinary durable submission API problem"
                        );
                    }
                    let context = format!("durable submission of {event_id} failed");
                    return Err(match problem {
                        Some(problem) => anyhow::Error::new(arkret_sdk::http_client::Error::Api {
                            status: problem.status,
                            error: problem,
                            retry_after,
                        })
                        .context(context),
                        None => anyhow::anyhow!("{context}: {error}"),
                    });
                }
                OutboundEngineOutcome::Retry { item, delay } if item.event_id() == &event_id => {
                    if retry_scope == InteractiveRetryScope::RealmBootstrap
                        && !is_retryable_authority_item(&item)
                        && !crate::api_error::is_realm_bootstrap_temporarily_unavailable_detail(
                            item.last_error.as_deref(),
                        )
                    {
                        return Err(DurablyQueuedError {
                            operation_id: local_operation_id,
                            reason: item.last_error.clone(),
                        }
                        .into());
                    }
                    if interactive_retries >= 4 {
                        return Err(DurablyQueuedError {
                            operation_id: local_operation_id,
                            reason: item.last_error.clone(),
                        }
                        .into());
                    }
                    interactive_retries = interactive_retries.saturating_add(1);
                    delay
                }
                OutboundEngineOutcome::Idle => {
                    // Either an earlier item is backing off, or this one was
                    // quarantined. Both leave the write durably queued.
                    return Err(DurablyQueuedError {
                        operation_id: local_operation_id,
                        reason: None,
                    }
                    .into());
                }
                // An older item in the same lane settled or backed off. Keep
                // draining until this write's turn comes.
                OutboundEngineOutcome::Committed { item, .. }
                | OutboundEngineOutcome::Rejected { item, .. }
                | OutboundEngineOutcome::Failed { item, .. } => {
                    check()?;
                    self.settle_outbound_item(&outbound, &item);
                    continue;
                }
                OutboundEngineOutcome::Retry { item, delay } => {
                    if retry_scope == InteractiveRetryScope::RealmBootstrap
                        && !is_retryable_authority_item(&item)
                        && !crate::api_error::is_realm_bootstrap_temporarily_unavailable_detail(
                            item.last_error.as_deref(),
                        )
                    {
                        return Err(DurablyQueuedError {
                            operation_id: local_operation_id,
                            reason: item.last_error.clone().map(|reason| {
                                format!(
                                    "blocked by earlier operation {}: {reason}",
                                    item.event_id()
                                )
                            }),
                        }
                        .into());
                    }
                    if interactive_retries >= 4 {
                        let blocking = item.event_id().to_string();
                        return Err(DurablyQueuedError {
                            operation_id: local_operation_id,
                            reason: item.last_error.clone().map(|reason| {
                                format!("blocked by earlier operation {blocking}: {reason}")
                            }),
                        }
                        .into());
                    }
                    interactive_retries = interactive_retries.saturating_add(1);
                    delay
                }
            };
            if delay > arkret_retry::SPEC_RETRY_WINDOW.saturating_sub(retry_started.elapsed()) {
                return Err(DurablyQueuedError {
                    operation_id: local_operation_id,
                    reason: Some("retry delay exceeds the remaining interactive budget".into()),
                }
                .into());
            }
            writer.wait_for_retry(delay).await;
            check()?;
            // A second writer can settle our frozen request during backoff.
            // Resume from the exact Event's durable result before forwarding again.
            if let Some(item) = self.retained_terminal_item(&outbound, &event_id).await? {
                check()?;
                if let Some(commit) = item.commit() {
                    self.run_post_accept(&post_accept, &item, commit).await?;
                }
                self.settle_outbound_item(&outbound, &item);
                return Ok(item);
            }
        }
    }
}
