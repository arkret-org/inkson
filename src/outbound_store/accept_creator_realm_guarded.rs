use super::*;

impl InksonOutboundStore {
    pub(crate) async fn accept_creator_realm_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        accepted_create: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
        genesis_absence: arkret_wire::RealmStateSnapshot,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.accept_realm(accepted_create, genesis_absence)?;
        self.replace_creator_record_guarded(expected, next, own_client)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn pin_creator_governance(
        &self,
        expected: MlsCreatorBootstrapRecord,
        evidence: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapGovernanceEvidence,
    ) -> garth::Result<()> {
        self.pin_creator_governance_guarded(expected, evidence, None)
            .await
    }

    pub(crate) async fn pin_creator_governance_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        evidence: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapGovernanceEvidence,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.pin_governance(evidence)?;
        self.replace_creator_record_guarded(expected, next, own_client)
            .await
    }

    pub(crate) async fn persist_creator_epoch_zero(
        &self,
        expected: MlsCreatorBootstrapRecord,
        unit: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapEpochZero,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.persist_epoch_zero(unit)?;
        self.replace_creator_record(expected, next).await
    }

    /// Establish the signed original and its ledger item with one vault commit.
    pub(crate) async fn queue_creator_genesis(
        &self,
        expected: MlsCreatorBootstrapRecord,
        signed: arkret_sdk::AuthoredEvent,
    ) -> garth::Result<garth::QueuedSubmission> {
        let submission = crate::event_submit::creator_genesis_submission(&expected, &signed)
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let mut next = expected.clone();
        next.queue_genesis(signed)?;
        self.mutate_state(|state| {
            let record = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage("creator queue lost its durable record".into())
                })?;
            if record != &next && record != &expected {
                return Err(garth::Error::Storage(
                    "creator queue changed in another holder; reread the frozen original".into(),
                ));
            }
            let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                items: std::mem::take(&mut state.items),
            });
            if let Some(existing) = queue.get(&submission.event_id) {
                if existing.request() != &submission.request {
                    return Err(garth::Error::Storage(
                        "creator Genesis queue has different frozen bytes".into(),
                    ));
                }
            } else {
                queue.enqueue(submission.clone(), crate::clock::now_utc())?;
            }
            state.items = queue.into_snapshot().items;
            *record = next;
            Ok(submission)
        })
        .await
    }

    /// Bind exact verified acceptance and stop its retained ledger atomically.
    #[cfg(test)]
    pub(crate) async fn accept_creator_genesis(
        &self,
        expected: MlsCreatorBootstrapRecord,
        accepted: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedGenesis,
    ) -> garth::Result<()> {
        self.accept_creator_genesis_guarded(expected, accepted, None)
            .await
    }

    pub(crate) async fn accept_creator_genesis_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        accepted: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedGenesis,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.accept_genesis(accepted.clone())?;
        self.mutate_state(|state| {
            check_creator_own_source(own_client, expected.intent())?;
            let record = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage("creator acceptance lost its signed original".into())
                })?;
            if record != &next && record != &expected {
                return Err(garth::Error::Storage(
                    "creator acceptance changed in another holder".into(),
                ));
            }
            let item = state
                .items
                .iter_mut()
                .find(|item| item.event_id() == &accepted.accepted().event.event_id)
                .ok_or_else(|| {
                    garth::Error::Storage("creator acceptance lost its queue item".into())
                })?;
            if item
                .commit()
                .is_some_and(|commit| commit != &accepted.accepted().commit)
            {
                return Err(garth::Error::Storage(
                    "creator queue outcome disagrees with exact accepted Commit".into(),
                ));
            }
            item.submission.state = garth::SubmissionState::Committed {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: Box::new(accepted.accepted().commit.clone()),
            };
            item.status = garth::SendQueueStatus::Committed;
            item.settled_at = Some(accepted.accepted().commit.committed_at);
            item.last_error = None;
            *record = next;
            Ok(())
        })
        .await
    }

    /// Stop and remove the losing original in the same commit as its durable
    /// terminal diagnostics. The retained record cannot become write-ready.
    /// Preserve the original recovery unit before returning a private/accepted
    /// inconsistency to its caller. Every related queue and index stops in CAS.
    pub(crate) async fn quarantine_creator(
        &self,
        expected: MlsCreatorBootstrapRecord,
        invariant: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapInvariant,
        detail: String,
        known: Option<
            arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapKnownGenesis,
        >,
    ) -> garth::Result<()> {
        self.quarantine_creator_guarded(expected, invariant, detail, known, None)
            .await
    }

    pub(crate) async fn quarantine_creator_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        invariant: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapInvariant,
        detail: String,
        known: Option<
            arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapKnownGenesis,
        >,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            check_creator_own_source(own_client, expected.intent())?;
            let position = state
                .creator_bootstrap_records
                .iter()
                .position(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage(
                        "creator quarantine lost the authenticated original".into(),
                    )
                })?;
            let record = &state.creator_bootstrap_records[position];
            if record.quarantine_diagnostic().is_some() {
                return Ok(());
            }
            if record != &expected {
                return Err(garth::Error::Storage(
                    "creator quarantine must reread the changed original".into(),
                ));
            }
            creator_quarantine::stop_creator(state, position, invariant, detail, known)
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn supersede_creator(
        &self,
        expected: MlsCreatorBootstrapRecord,
        winner: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapWinner,
    ) -> garth::Result<()> {
        self.supersede_creator_guarded(expected, winner, None).await
    }

    pub(crate) async fn supersede_creator_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        winner: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapWinner,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.supersede(winner)?;
        let loser = expected
            .queued_genesis()
            .map(|queued| queued.outbound_queue_item_id().clone())
            .or_else(|| {
                expected
                    .rejection()
                    .map(|rejection| rejection.event_id().clone())
            });
        self.mutate_state(|state| {
            check_creator_own_source(own_client, expected.intent())?;
            let record = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage("superseded creator lost its original record".into())
                })?;
            if record != &next && record != &expected {
                return Err(garth::Error::Storage(
                    "creator winner changed in another holder".into(),
                ));
            }
            if let Some(loser) = loser {
                state.items.retain(|item| item.event_id() != &loser);
            }
            *record = next;
            Ok(())
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn reopen_creator(
        &self,
        expected: MlsCreatorBootstrapRecord,
        absence: MlsCreatorBootstrapVerifiedAbsence,
    ) -> garth::Result<()> {
        self.reopen_creator_guarded(expected, absence, None).await
    }

    pub(crate) async fn reopen_creator_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        absence: MlsCreatorBootstrapVerifiedAbsence,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        let old_id = expected
            .rejection()
            .ok_or_else(|| {
                garth::Error::Storage("creator restart requires a rejected attempt".into())
            })?
            .event_id()
            .clone();
        let mut next = expected.clone();
        next.reopen_rejected(absence)?;
        self.mutate_state(|state| {
            check_creator_own_source(own_client, expected.intent())?;
            let record = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage("creator restart lost its terminal attempt".into())
                })?;
            if record != &expected && record != &next {
                return Err(garth::Error::Storage(
                    "creator restart changed in another holder".into(),
                ));
            }
            state.items.retain(|item| item.event_id() != &old_id);
            *record = next;
            Ok(())
        })
        .await
    }

    pub(crate) async fn ensure_creator_automatic_replay_allowed(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> garth::Result<()> {
        self.inspect_state(|state| {
            if state.creator_bootstrap_records.iter().any(|record| {
                record.intent().effective_scope() == scope
                    && record.quarantine_diagnostic().is_some()
            }) {
                return Err(garth::Error::Storage(
                    "creator recovery is quarantined; all automatic queue replay stops".into(),
                ));
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn check_creator_artifact_candidate(
        &self,
        event: &arkret_sdk::Event,
    ) -> garth::Result<()> {
        self.inspect_state(|state| {
            if let Some(record) = state
                .creator_bootstrap_records
                .iter()
                .find(|record| record.intent().effective_scope() == &event.scope_ref)
                && record
                    .queued_genesis()
                    .is_none_or(|queued| queued.signed_genesis().event() != event)
            {
                return Err(garth::Error::Storage(
                    "accepted artifact cannot adopt a losing creator private unit".into(),
                ));
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn converge_creator_artifacts(
        &self,
        expected: MlsCreatorBootstrapRecord,
        artifacts: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapArtifacts,
    ) -> garth::Result<()> {
        let mut next = expected.clone();
        next.converge_artifacts(artifacts)?;
        self.replace_creator_record(expected, next).await
    }

    /// The record and the receipt consumed by every send gate share one CAS.
    pub(crate) async fn publish_creator_ready(
        &self,
        expected: MlsCreatorBootstrapRecord,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            let record = state.creator_bootstrap_records.iter_mut().find(|record|
                record.intent().effective_scope() == expected.intent().effective_scope())
                .ok_or_else(|| garth::Error::Storage("creator ready publication lost its durable artifacts".into()))?;
            if record.ready_receipt().is_some() {
                if record != &expected { return Err(garth::Error::Storage("creator ready publication changed in another holder".into())); }
                return Ok(());
            }
            if record != &expected { return Err(garth::Error::Storage("creator artifacts changed before ready publication; reread".into())); }
            let position = state.commit_position.checked_add(1).ok_or_else(|| garth::Error::Storage("outbound vault commit position exhausted".into()))?;
            let receipt = arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapReadyReceipt::new(record, position)?;
            record.publish_ready(receipt.clone())?;
            state.creator_ready_index.push(receipt);
            Ok(())
        }).await
    }

    /// This reads the committed vault, validating record, artifact and index
    /// together. A cached emitted flag has no authority to open this slot.
    pub(crate) async fn check_creator_ready_slot(
        &self,
        scope: &arkret_sdk::ScopeRef,
        genesis: &arkret_sdk::EventId,
    ) -> garth::Result<Option<MlsCreatorBootstrapRecord>> {
        self.inspect_state(|state| {
            if let Some(record) = state
                .creator_bootstrap_records
                .iter()
                .find(|record| record.intent().effective_scope() == scope)
            {
                if let Some(winner) = record.superseded_winner() {
                    if &winner.accepted().event.event_id != genesis {
                        return Err(garth::Error::Storage(
                            "superseded creator names another winning Genesis".into(),
                        ));
                    }
                    return Ok(Some(record.clone()));
                }
                let receipt = record.ready_receipt().ok_or_else(|| {
                    garth::Error::Storage(
                        "creator artifacts and ready index are not durably published".into(),
                    )
                })?;
                if receipt.accepted_genesis_event_id() != genesis {
                    return Err(garth::Error::Storage(
                        "creator private artifact belongs to another accepted Genesis".into(),
                    ));
                }
                return Ok(Some(record.clone()));
            }
            Ok(None)
        })
        .await
    }

    pub(super) async fn replace_creator_record(
        &self,
        expected: MlsCreatorBootstrapRecord,
        next: MlsCreatorBootstrapRecord,
    ) -> garth::Result<()> {
        self.replace_creator_record_guarded(expected, next, None)
            .await
    }

    pub(super) async fn replace_creator_record_guarded(
        &self,
        expected: MlsCreatorBootstrapRecord,
        next: MlsCreatorBootstrapRecord,
        own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        next.validate()?;
        self.mutate_state(|state| {
            check_creator_own_source(own_client, expected.intent())?;
            let record = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|record| {
                    record.intent().effective_scope() == expected.intent().effective_scope()
                })
                .ok_or_else(|| {
                    garth::Error::Storage("creator transaction lost its durable intent".into())
                })?;
            if record == &next {
                return Ok(());
            }
            if record != &expected {
                return Err(garth::Error::Storage(
                    "creator transaction changed in another holder; reread its committed state"
                        .into(),
                ));
            }
            *record = next;
            Ok(())
        })
        .await
    }

    pub(super) async fn mutate_dispatches<R>(
        &self,
        mutation: impl FnOnce(&mut garth::SendQueue, &mut ScheduledDispatches) -> garth::Result<R>,
    ) -> garth::Result<R> {
        self.mutate_state(|state| {
            let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                items: std::mem::take(&mut state.items),
            });
            let result = mutation(&mut queue, &mut state.scheduled_dispatches)?;
            state.items = queue.into_snapshot().items;
            Ok(result)
        })
        .await
    }

    pub(crate) async fn scheduled_dispatch(
        &self,
        id: &arkret_identifiers::ScheduledSendId,
    ) -> garth::Result<Option<garth::SendQueueItem>> {
        self.mutate_dispatches(|queue, dispatches| {
            let Some(event_id) = dispatches.get(id) else {
                return Ok(None);
            };
            queue
                .items()
                .iter()
                .find(|item| item.event_id() == event_id)
                .cloned()
                .map(Some)
                .ok_or_else(|| {
                    garth::Error::Storage("scheduled dispatch lost its frozen Event".to_owned())
                })
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn resolve_scheduled_dispatch<F, Fut>(
        &self,
        id: arkret_identifiers::ScheduledSendId,
        author: F,
    ) -> garth::Result<garth::QueuedSubmission>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = garth::Result<garth::QueuedSubmission>>,
    {
        // Keep the first lookup, one-shot host authoring and the atomic bind
        // together across every scheduled producer in this holder runtime.
        static AUTHORING_GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> =
            std::sync::OnceLock::new();
        let _authoring_guard = AUTHORING_GATE
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        if let Some(existing) = self.scheduled_dispatch(&id).await? {
            return Ok(existing.submission);
        }
        let submission = author().await?;
        // Exercise the same durable boundary as the production CAS. This
        // offline store test only needs a serializable signed request.
        let candidate = ScheduledCandidate {
            pending_revision: 1,
            executor: arkret_sdk::DeviceId::new(
                "ak:device:01904100-0000-7000-8000-000000000003".to_owned(),
            )
            .unwrap(),
            message_id: arkret_sdk::MessageId::from_event_id(&submission.event_id),
            lock_event: submission.primary_event().clone(),
            submission,
        };
        let stored = self
            .scheduled_candidate(&id, Some(candidate))
            .await?
            .unwrap();
        assert!(self.scheduled_dispatch(&id).await?.is_none());
        self.freeze_scheduled_dispatch(id, stored.submission).await
    }

    pub(crate) async fn freeze_scheduled_dispatch(
        &self,
        id: arkret_identifiers::ScheduledSendId,
        submission: garth::QueuedSubmission,
    ) -> garth::Result<garth::QueuedSubmission> {
        self.mutate_state(|state| {
            let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                items: std::mem::take(&mut state.items),
            });
            let dispatches = &mut state.scheduled_dispatches;
            if let Some(event_id) = dispatches.get(&id) {
                let existing = queue
                    .items()
                    .iter()
                    .find(|item| item.event_id() == event_id)
                    .map(|item| item.submission.clone())
                    .ok_or_else(|| {
                        garth::Error::Storage("scheduled dispatch lost its frozen Event".to_owned())
                    })?;
                if existing.request != submission.request {
                    return Err(garth::Error::Protocol(
                        "scheduled dispatch changed its frozen request".into(),
                    ));
                }
                state.items = queue.into_snapshot().items;
                return Ok(existing);
            }
            if let Some(candidate) = state.scheduled_candidates.remove(&id) {
                if candidate.submission.request != submission.request {
                    return Err(garth::Error::Protocol(
                        "scheduled candidate changed its frozen request".into(),
                    ));
                }
            } else {
                return Err(garth::Error::Protocol("scheduled candidate missing".into()));
            }
            let event_id = submission.event_id.clone();
            queue.enqueue_with_local_operation(
                submission.clone(),
                crate::clock::now_utc(),
                Some(id.to_string()),
            )?;
            dispatches.insert(id, event_id);
            state.items = queue.into_snapshot().items;
            Ok(submission)
        })
        .await
    }
}
