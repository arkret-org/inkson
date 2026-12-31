use super::*;

impl EventSubmitter {
    pub(crate) async fn creator_bootstrap_records(
        &self,
    ) -> anyhow::Result<
        Vec<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord>,
    > {
        Ok(self
            .outbound(OutboundLane::Standard)?
            .store()
            .creator_records(&arkret_sdk::ActorId::account(self.authority()?.clone()))
            .await?)
    }

    /// Submit already-signed Events one at a time, in order, to the same
    /// governance Station.
    ///
    /// Only for independent Events. Registered atomic units have their own
    /// submitters and must never be split across requests.
    pub(crate) async fn submit_signed_sdk_events_in_order(
        &self,
        sdk_events: &[arkret_sdk::AuthoredEvent],
    ) -> anyhow::Result<Vec<EventSubmissionProgress>> {
        anyhow::ensure!(
            !sdk_events.is_empty(),
            "an ordered submission must not be empty"
        );
        for event in sdk_events {
            self.ensure_application_send_gate(&EventIntent::from_authored(event))
                .await?;
        }
        let mut writer = OutboundWriter::acquire().await;
        let mut results = Vec::with_capacity(sdk_events.len());
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("submit_ordered");
        for event in sdk_events {
            // Realm genesis derives its Realm from the signed Event ID. Control
            // streams also have a Realm, but neither has an MLS group.
            if let Some(realm_id) = event.realm_id() {
                self.ensure_realm_detail_current(realm_id.as_str()).await?;
            } else {
                self.ensure_realm_detail_current(event.scope_ref.effective_scope_key()?)
                    .await?;
            }
            let submission = event_submission(event)?;
            let item = self
                .enqueue_and_drive(
                    &mut writer,
                    QueuedWrite {
                        lane: OutboundLane::Standard,
                        submission,
                        local_operation_id: event.event_id().to_string(),
                        post_accept: PostAccept::None,
                        retry_scope: InteractiveRetryScope::Ordinary,
                    },
                )
                .await?;
            results.push(settled_outbound_result(&item)?);
        }
        Ok(results)
    }

    /// Freeze and submit the complete Realm founding unit as a single queue item.
    ///
    /// The unit is authored before anything is enqueued because its members
    /// name each other by final identity: every follow-up is scoped to the
    /// Realm the create Event derives.
    pub(crate) async fn submit_realm_bootstrap_durable(
        &self,
        steps: Vec<EventUnitStep>,
        local_operation_id: String,
        mls_creator_device: Option<&arkret_sdk::DeviceId>,
    ) -> anyhow::Result<CommittedRealmBootstrap> {
        let mut writer = OutboundWriter::acquire().await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("bootstrap_realm");
        if mls_creator_device.is_some() {
            self.ensure_encrypted_entry_recovery().await?;
        }
        let mut events = self.author_event_unit(steps).await?;
        let realm_id = events
            .first()
            .ok_or_else(|| anyhow::anyhow!("Realm bootstrap unit is empty"))?
            .require_realm_id()?
            .clone();
        let actor = events[0]
            .actor_id
            .require_signing_principal_id()?
            .to_string();
        let discussion = crate::operation::ak_ops::initial_default_discussion_strand_create(
            realm_id.as_str(),
            &actor,
        )?
        .build_sdk_event("inkson")?;
        let mut strand = discussion
            .intent()
            .clone()
            .author_with_digest_suite(events[0].digest_suite())?;
        self.sign_authored_event(
            discussion.intent(),
            &mut strand,
            self.event_proof_context(events[0].digest_suite()).await?,
        )?;
        let id = arkret_sdk::StrandId::from_event_id(strand.event_id());
        events.push(strand);
        use arkret_sdk::EventPayloadExt as _;
        let mut settings = events[2].as_realm_settings_update()?;
        settings.settings.default_strand_id = Some(id);
        let select = crate::operation::TypedOperationBuilder::new::<
            arkret_sdk::event_spec::RealmSettingsUpdate,
        >(realm_id.as_str(), &actor, settings)
        .build_sdk_event("inkson")?;
        let mut default = select
            .intent()
            .clone()
            .author_with_digest_suite(events[0].digest_suite())?;
        self.sign_authored_event(
            select.intent(),
            &mut default,
            self.event_proof_context(events[0].digest_suite()).await?,
        )?;
        events[2] = default;
        let unit = arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission {
            unit_kind: arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
            idempotency_key: serde_json::from_value(serde_json::json!(local_operation_id))?,
            events: self.prepare_initial_submissions(&events).await?,
        };
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let (submission, creator) = if let Some(device) = mls_creator_device {
            let (submission, record) = self
                .prepare_creator_request(&scope, device, Some(FoundingPrefix::Ordinary(unit)), None)
                .await?;
            (submission, Some(record))
        } else {
            (QueuedSubmission::realm_bootstrap(unit)?, None)
        };
        let outbound = self.outbound(OutboundLane::Standard)?;
        let vault = outbound.store();
        let staged = vault
            .stage_founding(submission, local_operation_id, creator)
            .await?;
        let item = self.drive_first_founding(&mut writer, &staged).await?;
        if item.status != SendQueueStatus::Committed || mls_creator_device.is_none() {
            vault.retain_founding_result(&staged, &item).await?;
        }
        let garth::SubmissionState::UnitCommitted { outcome } = &item.submission.state else {
            settled_outbound_result(&item)?;
            anyhow::bail!("Realm bootstrap completed without its aggregate outcome");
        };
        let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(outcome) = outcome.as_ref() else {
            anyhow::bail!("Realm bootstrap returned a different aggregate unit");
        };
        outcome.validate()?;
        if mls_creator_device.is_some() {
            // On success the ready CAS consumes the staged queue entry. On
            // failure persist the complete response before releasing the writer.
            if let Err(error) = self.complete_creator_request(&scope, Some(&item)).await {
                vault.retain_founding_result(&staged, &item).await?;
                return Err(error);
            }
        } else {
            self.verify_creator_commits(item.request(), &outcome.commits)
                .await?;
        }
        self.settle_outbound_item(&outbound, &item);
        Ok(CommittedRealmBootstrap {
            realm_id,
            first_commit: outcome.commits[0].clone(),
        })
    }

    /// The first attempt already has durable request and transport intent.
    /// Keep intermediate claim bookkeeping local until its single settlement.
    async fn drive_first_founding(
        &self,
        writer: &mut OutboundWriter,
        staged: &garth::SendQueueItem,
    ) -> anyhow::Result<garth::SendQueueItem> {
        let engine = OutboundEngine::new(garth::MemoryOutboundQueueStore::new(), InksonHostClock);
        engine
            .store()
            .mutate_outbound(|queue| {
                queue.enqueue_with_local_operation(
                    staged.submission.clone(),
                    staged.enqueued_at,
                    staged.local_operation_id.clone(),
                )
            })
            .await?;
        let client = self.authority_client().await?;
        let options = arkret_sdk::http_client::ClientRequestOptions::new()
            .request_id(staged.event_id().to_string());
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody as Request;
        // A lost HTTP response leaves the founding outcome unknown. Only the
        // exact staged request may be retried, after the queue's backoff.
        let mut transport_fault = false;
        let outcome = engine
            .submit_next_checked_observed(
                &client,
                &options,
                |request| async move {
                    self.ensure_creator_quarantine_replay_fence(&request)
                        .await
                        .map_err(|e| e.to_string())?;
                    let slots = match &request {
                        Request::OrdinaryRealmBootstrap(unit) => unit.events.as_slice(),
                        Request::DirectConversationFounding(unit) => unit.events.as_slice(),
                        _ => return Err("expected founding request".into()),
                    };
                    for slot in slots {
                        let decision = queued_event_generation_decision(&slot.event)
                            .map_err(|e| e.to_string())?;
                        if decision != GenerationFenceDecision::Current {
                            return Err("founder signing generation changed".into());
                        }
                    }
                    self.verify_queued_publication(request)
                        .await
                        .map_err(|e| e.to_string())
                },
                |error| transport_fault = matches!(error, garth::Error::Http(_)),
            )
            .await?;
        match outcome {
            OutboundEngineOutcome::Committed { item, .. }
            | OutboundEngineOutcome::Rejected { item, .. } => Ok(*item),
            OutboundEngineOutcome::Retry { item, delay } => {
                let outbound = self.outbound(OutboundLane::Standard)?;
                outbound
                    .store()
                    .retain_founding_result(staged, &item)
                    .await?;
                let local_operation_id = staged
                    .local_operation_id
                    .clone()
                    .context("missing founding operation")?;
                if delay > arkret_retry::SPEC_RETRY_WINDOW
                    || !(transport_fault
                        || is_retryable_authority_item(&item)
                        || crate::api_error::is_realm_bootstrap_temporarily_unavailable_detail(
                            item.last_error.as_deref(),
                        ))
                {
                    return Err(DurablyQueuedError {
                        operation_id: local_operation_id,
                        reason: item.last_error.clone(),
                    }
                    .into());
                }
                writer.wait_for_retry(delay).await;
                self.enqueue_and_drive(
                    writer,
                    QueuedWrite {
                        lane: OutboundLane::Standard,
                        submission: staged.submission.clone(),
                        local_operation_id,
                        post_accept: PostAccept::None,
                        retry_scope: InteractiveRetryScope::RealmBootstrap,
                    },
                )
                .await
            }
            OutboundEngineOutcome::Failed {
                item,
                error,
                problem,
                retry_after,
            } => {
                self.outbound(OutboundLane::Standard)?
                    .store()
                    .retain_founding_result(staged, &item)
                    .await?;
                if let Some(error) = problem {
                    return Err(arkret_sdk::http_client::Error::Api {
                        status: error.status,
                        error,
                        retry_after,
                    }
                    .into());
                }
                anyhow::bail!("{error}")
            }
            OutboundEngineOutcome::Idle => anyhow::bail!("founding attempt was not due"),
        }
    }

    pub(crate) async fn creator_bootstrap_record(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<
        Option<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord>,
    > {
        Ok(self
            .outbound(OutboundLane::Standard)?
            .store()
            .creator_record(
                &arkret_sdk::ActorId::account(self.authority()?.clone()),
                scope,
            )
            .await?)
    }

    pub(crate) async fn creator_bootstrap_intent(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<
        Option<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent>,
    > {
        Ok(self
            .outbound(OutboundLane::Standard)?
            .store()
            .creator_intent(
                &arkret_sdk::ActorId::account(self.authority()?.clone()),
                scope,
            )
            .await?)
    }

    /// Stage all five originals with the single-leaf private checkpoint before transport.
    pub(crate) async fn submit_direct_conversation_founding_durable(
        &self,
        steps: Vec<EventUnitStep>,
        peer: &arkret_sdk::AccountId,
    ) -> anyhow::Result<arkret_sdk::direct_conversation::DirectConversationFoundingPlan> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody as Request;
        use arkret_sdk::direct_conversation::DirectConversationFoundingPlan;
        let mut writer = OutboundWriter::acquire().await;
        let endpoint = crate::secure_key_store::active_device_seed_scope()
            .context("Direct founding requires an active device")?;
        anyhow::ensure!(
            self.authority()? == &endpoint.authority && self.state_store.is_some(),
            "Direct founding requires the active account store"
        );
        let peer_actor = serde_json::to_value(arkret_sdk::ActorId::account(peer.clone()))?;
        // Resolve can still report creation_required after a lost response.
        // A second click may only drive the original frozen unit for this pair.
        for record in self.creator_bootstrap_records().await? {
            let Some(Request::DirectConversationFounding(unit)) = record.request() else {
                continue;
            };
            if unit.events[2].event.payload.get("member_actor_id") != Some(&peer_actor) {
                continue;
            }
            let plan = DirectConversationFoundingPlan::from_events(
                unit.events.each_ref().map(|slot| &slot.event),
            )?;
            let scope = record.intent().effective_scope().clone();
            anyhow::ensure!(
                record.intent().creator_device_id() == &endpoint.device_id,
                "Direct founding belongs to another device"
            );
            drop(writer);
            self.activate_creator(&scope, &endpoint.device_id, false)
                .await?;
            return Ok(plan);
        }
        self.ensure_encrypted_entry_recovery().await?;
        let events = self.author_event_unit(steps).await?;
        let prefix: [_; 4] = self
            .prepare_initial_submissions(&events)
            .await?
            .try_into()
            .map_err(|_| anyhow::anyhow!("missing Direct founding prefix"))?;
        let scope = prefix[1].event.scope_ref.clone();
        let key = arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
            crate::clock::now_unix_ms(),
        ))?;
        let operation = key.as_uuid().to_string();
        let (submission, record) = self
            .prepare_creator_request(
                &scope,
                &endpoint.device_id,
                Some(FoundingPrefix::Direct(key, Box::new(prefix))),
                None,
            )
            .await?;
        let Request::DirectConversationFounding(unit) = &submission.request else {
            anyhow::bail!("missing Direct founding unit")
        };
        let plan = DirectConversationFoundingPlan::from_events(
            unit.events.each_ref().map(|slot| &slot.event),
        )?;
        let vault = self.outbound(OutboundLane::Standard)?.store().clone();
        let staged = vault
            .stage_founding(submission, operation, Some(record))
            .await?;
        let item = self.drive_first_founding(&mut writer, &staged).await?;
        if item.status != SendQueueStatus::Committed {
            vault.retain_founding_result(&staged, &item).await?;
            settled_outbound_result(&item)?;
            anyhow::bail!("Direct founding has no final acceptance");
        }
        if let Err(error) = self.complete_creator_request(&scope, Some(&item)).await {
            vault.retain_founding_result(&staged, &item).await?;
            return Err(error);
        }
        Ok(plan)
    }

    /// Freeze and durably persist a fully signed scheduled message before any
    /// submission I/O. Resolving or editing the plan after this boundary is
    /// forbidden.
    pub(crate) async fn submit_scheduled_send_event(
        &self,
        scheduled_send_id: arkret_identifiers::ScheduledSendId,
        submission: QueuedSubmission,
    ) -> anyhow::Result<EventSubmissionProgress> {
        let mut writer = OutboundWriter::acquire().await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("dispatch_scheduled");
        let submission = self
            .outbound(OutboundLane::Standard)?
            .store()
            .freeze_scheduled_dispatch(scheduled_send_id.clone(), submission)
            .await?;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id: scheduled_send_id.to_string(),
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        settled_outbound_result(&item)
    }

    /// Submit one `ak.mls.commit` together with its Welcome deliveries as a
    /// single atomic authority submission, then install the staged group state
    /// this device already holds.
    ///
    /// The Welcomes are producer-signed delivery objects, not Events: the
    /// Station either commits the Event and accepts every delivery, or neither.
    /// Installation happens as soon as the commit is authority-signed; the
    /// protocol has no recipient acknowledgement to wait for.
    pub(crate) async fn submit_mls_commit(
        &self,
        commit: arkret_sdk::AuthoredEvent,
        welcomes: Vec<arkret_wire::MlsWelcomeDelivery>,
        device_id: arkret_sdk::DeviceId,
        authority_hints: Vec<crate::mls::governance_proof::MlsLeafAuthorityHint>,
        state_store: &crate::runtime::input::StateStoreHandle,
        public_material: (Vec<u8>, Vec<u8>),
        mut staged_checkpoint: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> anyhow::Result<EventSubmissionProgress> {
        anyhow::ensure!(
            commit.kind == arkret_sdk::EventKind::MlsCommit,
            "the MLS commit lane carries only ak.mls.commit"
        );
        let authority = self.authority()?.clone();
        let mut writer = OutboundWriter::for_lane(OutboundLane::MlsCommit).await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("submit_mls");
        validate_signed_sdk_event_for_submit(commit.event(), commit.digest_suite())?;
        let material =
            arkret_wire::MlsGroupStateMaterial::from_bytes(&public_material.0, &public_material.1);
        material.decode_for_event(commit.event())?;
        let mut welcomes = welcomes;
        welcomes.sort_by(|left, right| left.welcome_id.cmp(&right.welcome_id));
        let submission = QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::MlsCommit(
            arkret_wire::MlsCommitSubmission {
                commit_event: commit.event().clone(),
                mls_group_state_material: Some(material),
                approval_signatures: None,
                recovery_source: None,
                welcomes,
                idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
                    crate::clock::now_unix_ms(),
                ))
                .map_err(anyhow::Error::from)?,
            },
        ))
        .map_err(anyhow::Error::from)?;
        let payload: arkret_sdk::MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&commit.event().payload)?)?;
        let base = state_store
            .read(|store| store.mls_checkpoint_for_scope(&commit.event().scope_ref))
            .ok_or_else(|| anyhow::anyhow!("MLS commit requires a local base"))?;
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = zeroize::Zeroizing::new(crate::mls::runtime::load_device_checkpoint_secret(
            secure.as_ref(),
            &authority,
            &device_id,
        )?);
        garth::mls::checkpoint::decrypt_envelope(&base, &secret)?;
        let binding = payload.governance_binding();
        anyhow::ensure!(
            base.group_id == staged_checkpoint.group_id
                && base.epoch == binding.previous_epoch()
                && base.group_state_event_id.as_ref() == binding.base_group_state_ref(),
            "MLS commit base changed"
        );
        staged_checkpoint.rebind(
            &secret,
            base.admission_epoch,
            base.group_state_event_id.clone(),
        )?;
        staged_checkpoint.epoch_started_at = base.epoch_started_at;
        staged_checkpoint.app_messages_observed = base.app_messages_observed;
        let outbound = self.outbound(OutboundLane::MlsCommit)?;
        outbound
            .store()
            .freeze_mls_commit(submission.clone(), staged_checkpoint)
            .await?;
        self.prepare_frozen_mls_checkpoint(outbound.store(), commit.event(), state_store)
            .await?;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::MlsCommit,
                    submission,
                    local_operation_id: commit.event_id().to_string(),
                    post_accept: PostAccept::InstallMlsCommit {
                        authority,
                        device_id,
                        authority_hints,
                        state_store: state_store.clone(),
                    },
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        settled_outbound_result(&item)
    }
}
