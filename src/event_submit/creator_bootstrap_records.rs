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
    /// There is no batch submission in the authority protocol: a founding unit
    /// is a sequence of ordinary Events, each answered by its own StreamCommit.
    /// The sequence stops at the first Event the Station refuses.
    pub(crate) async fn submit_signed_sdk_events_in_order(
        &self,
        sdk_events: &[arkret_sdk::AuthoredEvent],
    ) -> anyhow::Result<Vec<EventSubmissionProgress>> {
        let first = sdk_events
            .first()
            .ok_or_else(|| anyhow::anyhow!("an ordered submission must not be empty"))?;
        self.ensure_recovery_material_ready(&EventIntent::from_authored(first))
            .await?;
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

    /// Author a Realm's complete genesis unit, then submit its members in
    /// order through the durable queue.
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
        let events = self.author_event_unit(steps).await?;
        let realm_id = events
            .first()
            .ok_or_else(|| anyhow::anyhow!("Realm bootstrap unit is empty"))?
            .require_realm_id()?
            .clone();
        let unit = arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission {
            unit_kind: arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
            idempotency_key: serde_json::from_value(serde_json::json!(local_operation_id))?,
            events: self.prepare_initial_submissions(&events).await?,
        };
        let submission = QueuedSubmission::realm_bootstrap(unit)?;
        if let Some(device_id) = mls_creator_device {
            let intent = creator_intent_for_submission(&submission, device_id.clone())?;
            self.outbound(OutboundLane::Standard)?
                .store()
                .freeze_realm_creator_intent(intent, submission.clone())
                .await?;
        }
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id,
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::RealmBootstrap,
                },
            )
            .await?;
        let garth::SubmissionState::UnitCommitted { outcome } = &item.submission.state else {
            settled_outbound_result(&item)?;
            anyhow::bail!("Realm bootstrap completed without its aggregate outcome");
        };
        let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(outcome) = outcome.as_ref() else {
            anyhow::bail!("Realm bootstrap returned a different aggregate unit");
        };
        outcome.validate()?;
        Ok(CommittedRealmBootstrap {
            realm_id,
            first_commit: outcome.commits[0].clone(),
        })
    }

    /// Resume the two independent product Events before activating MLS. The
    /// vault CAS chooses each original signed submission across holder races.
    pub(crate) async fn ensure_creator_realm_default_discussion(
        &self,
        realm: &arkret_sdk::RealmId,
    ) -> anyhow::Result<arkret_sdk::StrandId> {
        use crate::outbound_store::CreatorDiscussionStep;
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let intent = self
            .creator_bootstrap_intent(&scope)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("default discussion requires a durable Realm creator")
            })?;
        let store = self.outbound(OutboundLane::Standard)?.store().clone();
        if let Some(strand) = store.completed_creator_discussion(realm).await? {
            return Ok(strand);
        }
        let mut writer = OutboundWriter::acquire().await;
        // The foreground or another holder may have completed while waiting.
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("create_discussion");
        if let Some(strand) = store.completed_creator_discussion(realm).await? {
            return Ok(strand);
        }
        let actor = intent
            .owner_actor_id()
            .require_signing_principal_id()?
            .as_str();
        let mut strand_id: Option<String> = None;
        for step in [CreatorDiscussionStep::Create, CreatorDiscussionStep::Select] {
            if store
                .creator_discussion_submission(realm, step)
                .await?
                .is_none()
            {
                self.wait_for_founding_projection(realm, &mut writer)
                    .await?;
                // Another holder may have won while Account sync had the lock.
                if let Some(strand) = store.completed_creator_discussion(realm).await? {
                    return Ok(strand);
                }
            }
            let submission =
                if let Some(original) = store.creator_discussion_submission(realm, step).await? {
                    original
                } else {
                    let operation = match step {
                        CreatorDiscussionStep::Create => {
                            crate::operation::ak_ops::initial_default_discussion_strand_create(
                                realm.as_str(),
                                actor,
                            )?
                        }
                        CreatorDiscussionStep::Select => {
                            crate::operation::ak_ops::realm_set_default_strand(
                                realm.as_str(),
                                actor,
                                strand_id.as_ref().ok_or_else(|| {
                                    anyhow::anyhow!("default Strand has not committed")
                                })?,
                            )?
                        }
                    }
                    .build_sdk_event("inkson")?;
                    self.ensure_recovery_material_ready(operation.intent())
                        .await?;
                    self.ensure_application_send_gate(operation.intent())
                        .await?;
                    self.refresh_direct_message_authority(operation.intent(), None)
                        .await?;
                    let signed = self.author_intent(operation.intent()).await?;
                    store
                        .freeze_creator_discussion_step(realm, step, event_submission(&signed)?)
                        .await?
                };
            let id = submission.event_id.clone();
            let item = self
                .enqueue_and_drive(
                    &mut writer,
                    QueuedWrite {
                        lane: OutboundLane::Standard,
                        submission,
                        local_operation_id: id.to_string(),
                        post_accept: PostAccept::None,
                        retry_scope: InteractiveRetryScope::Ordinary,
                    },
                )
                .await?;
            settled_outbound_result(&item)?;
            if matches!(step, CreatorDiscussionStep::Create) {
                strand_id = Some(arkret_sdk::StrandId::from_event_id(&id).into_string());
            }
        }
        Ok(arkret_sdk::StrandId::new(strand_id.ok_or_else(|| {
            anyhow::anyhow!("default Strand missing")
        })?)?)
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

    /// Submit the founding unit of a Direct Conversation.
    ///
    /// Freeze all four signed Events in one durable atomic submission. Its
    /// accepted result contains every original Commit in the submitted order.
    pub(crate) async fn submit_direct_conversation_founding_durable(
        &self,
        events: Vec<arkret_sdk::AuthoredEvent>,
    ) -> anyhow::Result<Vec<EventSubmissionProgress>> {
        let mut writer = OutboundWriter::acquire().await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let _trace = OutboundWriterTrace::acquired("found_direct");
        let idempotency_key = arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
            crate::clock::now_unix_ms(),
        ))?;
        let local_operation_id = idempotency_key.as_uuid().to_string();
        let unit = arkret_models_kernel::authority_commit::DirectConversationFoundingUnitSubmission {
            unit_kind: arkret_models_kernel::authority_commit::DirectConversationFoundingUnitKind::DirectConversationFounding,
            idempotency_key,
            events: self.prepare_initial_submissions(&events).await?.try_into()
                .map_err(|_| anyhow::anyhow!("Direct Conversation founding requires exactly four Events"))?,
        };
        let submission = QueuedSubmission::direct_conversation_founding(unit)?;
        let device = submission
            .primary_event()
            .account_device_producer()?
            .ok_or_else(|| {
                anyhow::anyhow!("Direct Conversation founder requires its signed device")
            })?
            .device_id;
        let intent = creator_intent_for_submission(&submission, device)?;
        // Direct scopes are encrypted from their founding. Freeze their exact
        // creator transaction with the original four Events before forwarding;
        // a lost receipt must resume this intent rather than legacy epoch zero.
        self.outbound(OutboundLane::Standard)?
            .store()
            .freeze_creator_intent(intent, submission.clone())
            .await?;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id,
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::RealmBootstrap,
                },
            )
            .await?;
        let garth::SubmissionState::UnitCommitted { outcome } = &item.submission.state else {
            settled_outbound_result(&item)?;
            anyhow::bail!("Direct Conversation founding completed without its aggregate outcome");
        };
        let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::DirectConversationFounding(outcome) = outcome.as_ref() else {
            anyhow::bail!("Direct Conversation founding returned a different aggregate unit");
        };
        Ok(events
            .iter()
            .zip(&outcome.commits)
            .map(|(event, commit)| {
                EventSubmissionProgress::committed(event.event_id().to_string(), commit.clone())
            })
            .collect())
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
        staged_checkpoint.group_state_event_id =
            payload.governance_binding().base_group_state_ref().cloned();
        if let Some(base) =
            state_store.read(|store| store.mls_checkpoint_for_scope(&commit.event().scope_ref))
        {
            staged_checkpoint.admission_epoch = base.admission_epoch;
            staged_checkpoint.epoch_started_at = base.epoch_started_at;
            staged_checkpoint.app_messages_observed = base.app_messages_observed;
        }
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
