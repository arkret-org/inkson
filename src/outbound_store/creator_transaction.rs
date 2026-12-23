use super::*;

impl InksonOutboundStore {
    pub(crate) async fn stage_creator(
        &self,
        record: MlsCreatorBootstrapRecord,
        submission: garth::QueuedSubmission,
        prior: Option<&MlsCreatorBootstrapRecord>,
    ) -> garth::Result<()> {
        self.mutate_state(|state| state.stage_creator(record, submission, prior))
            .await
    }

    /// Freeze the first transport attempt in the same transaction as the
    /// creator checkpoint. The ordinary queue owns subsequent retries.
    pub(crate) async fn stage_founding(
        &self,
        submission: garth::QueuedSubmission,
        operation: String,
        creator: Option<MlsCreatorBootstrapRecord>,
    ) -> garth::Result<garth::SendQueueItem> {
        self.mutate_state(|state| {
            let id = submission.event_id.clone();
            if state.items.iter().any(|item| item.event_id() == &id) {
                return Err(garth::Error::Storage(
                    "founding attempt already staged".into(),
                ));
            }
            if let Some(record) = creator {
                state.stage_creator(record, submission, None)?;
            } else {
                let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                    items: std::mem::take(&mut state.items),
                });
                queue.enqueue_with_local_operation(
                    submission,
                    crate::clock::now_utc(),
                    Some(operation),
                )?;
                state.items = queue.into_snapshot().items;
            }
            let item = state
                .items
                .iter_mut()
                .find(|item| item.event_id() == &id)
                .ok_or_else(|| garth::Error::Storage("missing staged founding unit".into()))?;
            item.attempts = 1;
            item.transport_started = true;
            Ok(item.clone())
        })
        .await
    }

    pub(crate) async fn retain_founding_result(
        &self,
        staged: &garth::SendQueueItem,
        result: &garth::SendQueueItem,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            let Some(item) = state
                .items
                .iter_mut()
                .find(|item| item.event_id() == staged.event_id())
            else {
                if state
                    .creator_bootstrap_records
                    .iter()
                    .any(|r| r.queue_id() == staged.event_id() && r.ready_receipt().is_some())
                {
                    return Ok(());
                }
                return Err(garth::Error::Storage(
                    "missing frozen founding request".into(),
                ));
            };
            if item.request() != result.request()
                || item.request() != staged.request()
                || (item.status.is_terminal() && item.submission != result.submission)
            {
                return Err(garth::Error::Storage("conflicting founding outcome".into()));
            }
            if item == staged || result.status == garth::SendQueueStatus::Committed {
                *item = result.clone();
                state.settle_creator_rejections()?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn finish_creator(
        &self,
        expected: &MlsCreatorBootstrapRecord,
        closed: MlsCreatorBootstrapRecord,
    ) -> garth::Result<()> {
        closed.validate()?;
        if closed.request().is_some()
            || expected.intent() != closed.intent()
            || expected.genesis_event_id() != closed.genesis_event_id()
        {
            return Err(garth::Error::Storage(
                "creator identity changed during settlement".into(),
            ));
        }
        self.mutate_state(|state| {
            let prior = state
                .creator_bootstrap_records
                .iter_mut()
                .find(|r| r.intent() == expected.intent())
                .ok_or_else(|| garth::Error::Storage("creator disappeared".into()))?;
            if *prior == closed {
                return Ok(());
            }
            if prior != expected {
                return Err(garth::Error::Storage(
                    "creator settlement lost the vault race".into(),
                ));
            }
            if closed.ready_receipt().is_some() || closed.superseded_winner().is_some() {
                state
                    .items
                    .retain(|item| item.event_id() != expected.queue_id());
            }
            *prior = closed;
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
                    if winner != genesis {
                        return Err(garth::Error::Storage(
                            "superseded creator names another winning Genesis".into(),
                        ));
                    }
                    return Ok(Some(record.clone()));
                }
                let receipt = record.ready_receipt().ok_or_else(|| {
                    garth::Error::Storage("creator receipt is not durably published".into())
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
