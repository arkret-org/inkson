use super::*;

impl InksonOutboundStore {
    /// The exact AccountId protecting this existing vault namespace.
    pub(crate) fn account_id(&self) -> Option<&arkret_sdk::AccountId> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.protection.as_ref().map(|(account, _)| account)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Some(&self.authority)
        }
    }

    /// Freeze the signed retry unit and its encrypted provider state in the
    /// same existing vault write. No checkpoint is published before this cut.
    pub(crate) async fn freeze_mls_commit(
        &self,
        submission: garth::QueuedSubmission,
        checkpoint: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            let event = submission.primary_event();
            if event.kind != arkret_sdk::EventKind::MlsCommit {
                return Err(garth::Error::Protocol(
                    "MLS recovery unit is not a Commit".into(),
                ));
            }
            let payload: arkret_sdk::MlsCommitPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            let binding = payload.governance_binding();
            if checkpoint.scope_key != event.scope_ref.effective_scope_key()?
                || checkpoint.group_id != binding.mls_group_id()?.as_str()
                || checkpoint.epoch != binding.previous_epoch()
                || checkpoint.group_state_event_id.as_ref() != binding.base_group_state_ref()
            {
                return Err(garth::Error::Protocol(
                    "MLS retry checkpoint differs from its signed base".into(),
                ));
            }
            let event_id = event.event_id.clone();
            for queued in &state.items {
                let prior = queued.submission.primary_event();
                if prior.event_id != event_id
                    && prior.scope_ref == event.scope_ref
                    && (matches!(
                        queued.status,
                        garth::SendQueueStatus::Queued | garth::SendQueueStatus::Forwarding
                    ) || (queued.status == garth::SendQueueStatus::Committed
                        && serde_json::from_value::<arkret_sdk::MlsCommitPayload>(
                            serde_json::to_value(&prior.payload)?,
                        )?
                        .governance_binding()
                        .next_epoch()
                            > checkpoint.epoch))
                {
                    return Err(garth::Error::Protocol(
                        "another original MLS transition still owns this scope".into(),
                    ));
                }
            }
            if let Some(existing) = state.mls_commit_checkpoints.get(&event_id)
                && existing != &checkpoint
            {
                return Err(garth::Error::Protocol(
                    "MLS retry substituted its original private checkpoint".into(),
                ));
            }
            let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                items: std::mem::take(&mut state.items),
            });
            if let Some(existing) = queue.get(&event_id) {
                if existing.request() != &submission.request {
                    return Err(garth::Error::Protocol(
                        "MLS retry substituted its original signed unit".into(),
                    ));
                }
            } else {
                queue.enqueue(submission, crate::clock::now_utc())?;
            }
            state.items = queue.into_snapshot().items;
            state.mls_commit_checkpoints.insert(event_id, checkpoint);
            Ok(())
        })
        .await
    }

    pub(crate) async fn unsettled_items(&self) -> garth::Result<Vec<garth::SendQueueItem>> {
        self.inspect_state(|state| {
            Ok(state
                .items
                .iter()
                .filter(|item| !item.status.is_terminal())
                .cloned()
                .collect())
        })
        .await
    }

    pub(crate) async fn retained_mls_items(&self) -> garth::Result<Vec<garth::SendQueueItem>> {
        self.inspect_state(|state| {
            Ok(state
                .items
                .iter()
                .filter(|item| state.mls_commit_checkpoints.contains_key(item.event_id()))
                .cloned()
                .collect())
        })
        .await
    }

    pub(crate) async fn mls_commit_checkpoint(
        &self,
        event_id: &arkret_sdk::EventId,
    ) -> garth::Result<Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>> {
        self.inspect_state(|state| Ok(state.mls_commit_checkpoints.get(event_id).cloned()))
            .await
    }

    pub(crate) async fn retire_mls_commit_checkpoint(
        &self,
        event_id: &arkret_sdk::EventId,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            state.mls_commit_checkpoints.remove(event_id);
            state.mls_rejection_cleanup_intents.remove(event_id);
            Ok(())
        })
        .await
    }

    pub(crate) async fn begin_mls_rejection_cleanup(
        &self,
        event: &arkret_sdk::Event,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            let item = state
                .items
                .iter()
                .find(|item| item.event_id() == &event.event_id)
                .ok_or_else(|| {
                    garth::Error::Storage("MLS cleanup has no durable retry unit".into())
                })?;
            if item.submission.primary_event() != event
                || item.status != garth::SendQueueStatus::Rejected
                || !matches!(
                    &item.submission.state,
                    garth::SubmissionState::Rejected {
                        status: arkret_wire::AuthorityRejectionStatus::Rejected,
                        ..
                    }
                )
            {
                return Err(garth::Error::Storage(
                    "MLS cleanup does not bind a durable rejected exact Event".into(),
                ));
            }
            let identity =
                arkret_sdk::canonical::canonical_sha256(&(item.request(), &item.submission.state))?
                    .to_string();
            if let Some(existing) = state.mls_rejection_cleanup_intents.get(&event.event_id)
                && existing != &identity
            {
                return Err(garth::Error::Storage(
                    "MLS cleanup identity conflict".into(),
                ));
            }
            state
                .mls_rejection_cleanup_intents
                .insert(event.event_id.clone(), identity);
            Ok(())
        })
        .await
    }
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn for_test_path(path: std::path::PathBuf) -> Self {
        Self {
            lane: OutboundLane::Standard,
            creator_decision: Default::default(),
            path,
            protection: None,
        }
    }

    pub(crate) fn open(
        authority: &arkret_sdk::AccountId,
        lane: OutboundLane,
    ) -> arkret_sdk::Result<Self> {
        let scope = outbound_storage_scope(authority, lane)?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(Self {
                lane,
                creator_decision: Default::default(),
                protection: Some((
                    authority.clone(),
                    crate::secure_key_store::default_secure_key_store("inkson"),
                )),
                path: crate::state::app_data_dir()
                    .join("outbound")
                    .join(format!("{scope}.json")),
            })
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(Self {
                lane,
                creator_decision: Default::default(),
                authority: authority.clone(),
                storage_key: format!("{OUTBOUND_QUEUE_KEY_PREFIX}{scope}"),
            })
        }
    }

    pub(super) async fn inspect_state<R>(
        &self,
        read: impl FnOnce(&DurableOutboundState) -> garth::Result<R>,
    ) -> garth::Result<R> {
        #[cfg(target_arch = "wasm32")]
        {
            let store = secure_outbound_store()?;
            let (_, state, quarantined) =
                read_validated_queue(store.as_ref(), &self.storage_key, Some(&self.authority))
                    .await?;
            if !quarantined {
                return read(&state);
            }
            // Use the normal compare-and-swap path for a required repair. A
            // concurrent writer may have repaired or replaced it since the read.
            let _guard = outbound_write_gate(self.lane).lock().await;
            mutate_authenticated_state_in_store(
                store.as_ref(),
                &self.storage_key,
                Some(&self.authority),
                |state| read(state),
            )
            .await
        }
        #[cfg(not(target_arch = "wasm32"))]
        self.mutate_state(|state| read(state)).await
    }

    pub(crate) async fn terminal_item(
        &self,
        id: &arkret_sdk::EventId,
    ) -> garth::Result<Option<garth::SendQueueItem>> {
        self.inspect_state(|state| {
            Ok(state
                .items
                .iter()
                .find(|item| item.event_id() == id && item.status.is_terminal())
                .cloned())
        })
        .await
    }

    pub(super) async fn mutate_state<R>(
        &self,
        mutation: impl FnOnce(&mut DurableOutboundState) -> garth::Result<R>,
    ) -> garth::Result<R> {
        let _write_guard = outbound_write_gate(self.lane).lock().await;
        #[cfg(not(target_arch = "wasm32"))]
        {
            mutate_state_in_file(
                &self.path,
                self.protection.as_ref().map(|(authority, store)| {
                    (
                        authority,
                        store.as_ref() as &dyn crate::secure_key_store::SecureKeyStore,
                    )
                }),
                mutation,
            )
            .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            let store = secure_outbound_store()?;
            mutate_authenticated_state_in_store(
                store.as_ref(),
                &self.storage_key,
                Some(&self.authority),
                mutation,
            )
            .await
        }
    }

    /// The verified gate decision is published with a terminal authority answer,
    /// never as a refreshed pin or an unregistered active-state amendment.
    #[cfg(test)]
    pub(crate) fn remember_creator_absence(
        &self,
        decision: (arkret_sdk::EventId, MlsCreatorBootstrapVerifiedAbsence),
    ) -> garth::Result<()> {
        self.remember_creator_absence_guarded(decision, None)
    }

    pub(crate) fn remember_creator_absence_guarded(
        &self,
        decision: (arkret_sdk::EventId, MlsCreatorBootstrapVerifiedAbsence),
        source: Option<arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    ) -> garth::Result<()> {
        if let Some(client) = &source {
            client.check_session()?;
        }
        *self
            .creator_decision
            .lock()
            .map_err(|_| garth::Error::Storage("creator decision lock poisoned".into()))? =
            Some((decision.0, decision.1, source));
        Ok(())
    }

    pub(crate) async fn freeze_creator_intent(
        &self,
        intent: MlsCreatorBootstrapIntent,
        submission: garth::QueuedSubmission,
    ) -> garth::Result<()> {
        self.mutate_state(|state| state.freeze_creator_intent(intent, submission))
            .await
    }

    /// Freeze the ordinary Realm product initializer with its original create.
    pub(crate) async fn freeze_realm_creator_intent(
        &self,
        intent: MlsCreatorBootstrapIntent,
        submission: garth::QueuedSubmission,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            if !matches!(submission.request,
                arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(_)) {
                return Err(garth::Error::Protocol("Realm initializer requires an ordinary founding unit".into()));
            }
            let realm = intent.effective_scope().require_realm_id()?.clone();
            state.freeze_creator_intent(intent, submission)?;
            state.creator_realm_discussions.entry(realm).or_default();
            Ok(())
        }).await
    }

    pub(crate) async fn creator_records(
        &self,
        owner: &arkret_sdk::ActorId,
    ) -> garth::Result<Vec<MlsCreatorBootstrapRecord>> {
        self.inspect_state(|state| {
            Ok(state
                .creator_bootstrap_records
                .iter()
                .filter(|record| record.intent().owner_actor_id() == owner)
                .cloned()
                .collect())
        })
        .await
    }

    /// Holder-local encryption choice. This does not assert protocol MLS
    /// activation; it only prevents publishing plaintext during bootstrap.
    pub(crate) async fn has_creator_intent_for_scope(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> garth::Result<bool> {
        self.inspect_state(|state| {
            Ok(state
                .creator_bootstrap_records
                .iter()
                .any(|record| record.intent().effective_scope() == scope))
        })
        .await
    }

    pub(crate) async fn creator_intent(
        &self,
        owner: &arkret_sdk::ActorId,
        scope: &arkret_sdk::ScopeRef,
    ) -> garth::Result<Option<MlsCreatorBootstrapIntent>> {
        self.mutate_state(|state| {
            Ok(state
                .creator_bootstrap_records
                .iter()
                .map(MlsCreatorBootstrapRecord::intent)
                .find(|intent| {
                    intent.owner_actor_id() == owner && intent.effective_scope() == scope
                })
                .cloned())
        })
        .await
    }

    pub(crate) async fn creator_record(
        &self,
        owner: &arkret_sdk::ActorId,
        scope: &arkret_sdk::ScopeRef,
    ) -> garth::Result<Option<MlsCreatorBootstrapRecord>> {
        self.inspect_state(|state| {
            Ok(state
                .creator_bootstrap_records
                .iter()
                .find(|record| {
                    record.intent().owner_actor_id() == owner
                        && record.intent().effective_scope() == scope
                })
                .cloned())
        })
        .await
    }

    /// Compare the whole previously read record while holding the vault's
    /// native OS lock or IndexedDB CAS. The queue and record share one commit.
    #[cfg(test)]
    pub(crate) async fn accept_creator_realm(
        &self,
        expected: MlsCreatorBootstrapRecord,
        accepted_create: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
        genesis_absence: arkret_wire::RealmStateSnapshot,
    ) -> garth::Result<()> {
        self.accept_creator_realm_guarded(expected, accepted_create, genesis_absence, None)
            .await
    }
}
