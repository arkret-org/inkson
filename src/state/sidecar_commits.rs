//! Private replay material, admitted only by the shared signature verifiers.

use std::collections::BTreeMap;

use arkret_models_collaboration::sidecar::SidecarAudienceState;
use arkret_sdk::{CommittedEventView, RealmStateSnapshot, StreamRef};

use super::LocalStateStore;

fn private_stream(snapshot: &RealmStateSnapshot) -> Result<&arkret_sdk::RealmId, String> {
    let [head] = snapshot.visible_stream_heads.as_slice() else {
        return Err("Private snapshot must have one stream".into());
    };
    let StreamRef::Realm {
        realm_id: sidecar_id,
    } = &head.stream_ref
    else {
        return Err("Private snapshot requires a Sidecar Realm stream".into());
    };
    if snapshot.realm_id.as_ref() != Some(sidecar_id)
        || snapshot.governance_generation != 0
        || snapshot.sidecar_history_definition().is_err()
        || !matches!(snapshot.retention_and_history_floor.stream_floors.as_slice(), [floor] if floor.stream_ref == head.stream_ref)
    {
        return Err("Private snapshot is not bound to a single independent stream".into());
    }
    Ok(sidecar_id)
}

#[derive(Clone, Default)]
pub(super) struct LivePrivateReplicas {
    replicas: imbl::OrdMap<String, std::sync::Arc<garth::own_station_results::OwnStationReplica>>,
    // One private stream per selected project. Dropping the subscription
    // immediately disables sends, without deleting history or the watermark.
    audience: Option<LiveAudience>,
}

#[derive(Clone)]
struct LiveAudience {
    subscription: std::sync::Weak<()>,
    session_epoch: u64,
    owner: arkret_sdk::AccountId,
    state: SidecarAudienceState,
}

impl std::fmt::Debug for LivePrivateReplicas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivePrivateReplicas")
            .field("count", &self.replicas.len())
            .finish()
    }
}

impl LocalStateStore {
    pub(crate) fn is_known_sidecar(&self, id: &str) -> bool {
        self.with_unoverlaid_account_fields(|state| {
            state.verified_sidecar_current_watermarks.contains_key(id)
                || state.verified_sidecar_current.contains_key(id)
        })
    }

    pub(crate) fn observed_sidecar_audience(&self, id: &str) -> Option<SidecarAudienceState> {
        self.with_unoverlaid_account_fields(|state| {
            state
                .verified_sidecar_current_watermarks
                .get(id)?
                .audience
                .clone()
        })
    }

    pub(crate) fn suspend_sidecar_audience(&mut self, sidecar: Option<&str>) {
        if self
            .sidecar_replicas
            .audience
            .as_ref()
            .is_some_and(|current| sidecar.is_none_or(|id| current.state.realm_id.as_str() == id))
        {
            self.sidecar_replicas.audience = None;
        }
    }

    pub(crate) fn stage_sidecar_audience(
        &mut self,
        proof: &crate::sidecar::VerifiedAudience,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let state = proof.state();
        let id = state.realm_id.as_str();
        let watermark = self
            .cached
            .verified_sidecar_current_watermarks
            .entry(id.to_owned())
            .or_default();
        if let Some(previous) = watermark.audience.as_ref() {
            proof.check_previous(previous).map_err(|e| e.to_string())?;
        }
        watermark.audience = Some(state.clone());
        Ok(())
    }

    pub(crate) fn publish_sidecar_audience(
        &mut self,
        proof: &crate::sidecar::VerifiedAudience,
        owner: &arkret_sdk::AccountId,
        subscription: &std::sync::Arc<()>,
    ) {
        let state = proof.state();
        if self.active_authority().as_ref() == Some(owner)
            && self
                .observed_sidecar_audience(state.realm_id.as_str())
                .as_ref()
                == Some(state)
        {
            self.sidecar_replicas.audience = Some(LiveAudience {
                subscription: std::sync::Arc::downgrade(subscription),
                session_epoch: crate::identity::device_directory::session_cache_epoch(),
                owner: owner.clone(),
                state: state.clone(),
            });
        }
    }

    pub(crate) fn live_sidecar_audience(&self, id: &str) -> Option<&SidecarAudienceState> {
        let LiveAudience {
            subscription,
            session_epoch,
            owner,
            state,
        } = self.sidecar_replicas.audience.as_ref()?;
        (subscription.upgrade().is_some()
            && *session_epoch == crate::identity::device_directory::session_cache_epoch()
            && self.active_authority().as_ref() == Some(owner)
            && state.realm_id.as_str() == id
            && !state.confirmation_pending
            && self.observed_sidecar_audience(id).as_ref() == Some(state))
        .then_some(state)
    }

    pub(crate) fn holds_complete_private_cut(&self, snapshot: &RealmStateSnapshot) -> bool {
        let Ok(id) = private_stream(snapshot) else {
            return false;
        };
        self.with_unoverlaid_account_fields(|state| {
            state
                .verified_sidecar_current
                .get(id.as_str())
                .is_some_and(|prior| &**prior == snapshot)
        }) && self.has_complete_sidecar_prefix(snapshot, &snapshot.visible_stream_heads[0])
    }
    pub(crate) fn retained_sidecar_replica(
        &self,
        id: &str,
    ) -> Option<garth::own_station_results::OwnStationReplica> {
        self.cached.verified_sidecar_current.get(id)?;
        self.sidecar_replicas
            .replicas
            .get(id)
            .map(|entry| (**entry).clone())
    }
    pub(crate) fn retain_sidecar_replica(
        &mut self,
        id: &str,
        replica: garth::own_station_results::OwnStationReplica,
    ) {
        self.sidecar_replicas
            .replicas
            .insert(id.into(), replica.into());
    }
}

impl LocalStateStore {
    /// Restore a hosted route only from the complete signed private current
    /// cut and its exact accepted context attachment. A local locator or a
    /// shape-only directory response cannot activate another Strand.
    pub(crate) fn verified_sidecar_for_source(
        &self,
        controller: &arkret_sdk::AccountId,
        realm: &str,
        strand: &arkret_sdk::StrandId,
    ) -> anyhow::Result<Option<arkret_sdk::Sidecar>> {
        use arkret_sdk::{EventKind, SidecarContextRef};
        let Some(home) = self.private_stream_for_project(controller, realm)? else {
            return Ok(None);
        };
        let (snapshot, histories) = self.verified_sidecar_inputs(&home)?;
        let (_, value) = snapshot.sidecar_history_definition()?;
        let sidecar: arkret_sdk::Sidecar = serde_json::from_value(value.clone())?;
        sidecar.validate_shape()?;
        let source = SidecarContextRef::Strand {
            strand_id: strand.clone(),
        };
        let history = histories
            .get(&home)
            .ok_or_else(|| anyhow::anyhow!("private history missing"))?;
        for full in history {
            let event = &full.event;
            if event.kind != EventKind::SidecarContextAttach {
                continue;
            }
            let payload: arkret_sdk::SidecarContextAttachPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate()?;
            if payload.source_context_ref == source
                && event.actor_id.as_account_id() == Some(controller)
                && event.scope_ref
                    == (arkret_sdk::ScopeRef::Realm {
                        realm_id: sidecar.id.clone(),
                    })
            {
                return Ok(Some(sidecar));
            }
        }
        Ok(None)
    }

    pub(crate) fn private_stream_for_project(
        &self,
        controller: &arkret_sdk::AccountId,
        realm: &str,
    ) -> anyhow::Result<Option<String>> {
        use arkret_sdk::{CurrentSelector, CurrentState};
        let home = self.with_unoverlaid_account_fields(|state| {
            let mut matches = state
                .verified_sidecar_current
                .iter()
                .filter(|(_, snapshot)| {
                    snapshot.current_state_entries.iter().any(|row| match row {
                        CurrentState::Value {
                            selector: CurrentSelector::Sidecar { .. },
                            value,
                            ..
                        } => serde_json::from_value::<arkret_sdk::Sidecar>(value.clone())
                            .is_ok_and(|item| {
                                item.source_realm_id.as_str() == realm
                                    && &item.controller_account_id == controller
                                    && private_stream(snapshot).ok() == Some(&item.id)
                            }),
                        _ => false,
                    })
                });
            let first = matches.next().map(|(id, _)| id.clone());
            anyhow::ensure!(
                matches.next().is_none(),
                "multiple private streams match this owner and project"
            );
            Ok::<_, anyhow::Error>(first)
        })?;
        Ok(home)
    }

    pub(crate) fn sidecar_streams_in_rows(
        &self,
        rows: &[CommittedEventView],
    ) -> std::collections::BTreeSet<StreamRef> {
        let mut streams = std::collections::BTreeSet::new();
        for row in rows {
            let stream_ref = &row.commit().stream_ref;
            if streams.contains(stream_ref) {
                continue;
            }
            let StreamRef::Realm { realm_id } = stream_ref else {
                continue;
            };
            let known_sidecar = self
                .cached
                .verified_sidecar_current
                .contains_key(realm_id.as_str())
                || serde_json::to_string(stream_ref)
                    .ok()
                    .is_some_and(|key| self.cached.verified_sidecar_history.contains_key(&key))
                || matches!(
                    row,
                    CommittedEventView::Full(full)
                        if full.event.is_sidecar_genesis()
                            || matches!(
                                full.event.kind,
                                arkret_sdk::EventKind::SidecarContextAttach
                                    | arkret_sdk::EventKind::SidecarAudienceConfirm
                                    | arkret_sdk::EventKind::SidecarExchangeControl
                            )
                );
            if known_sidecar {
                streams.insert(stream_ref.clone());
            }
        }
        streams
    }

    pub(crate) fn ingest_verified_sidecar_history(
        &mut self,
        page: &impl crate::transport::own_station_results::AcceptedPageRows,
    ) -> Result<usize, String> {
        if page
            .accepted_account()
            .is_some_and(|account| self.active_authority().as_ref() != Some(account))
        {
            return Err("ordinary accepted page belongs to another account store".into());
        }
        self.ensure_cached_loaded();
        let rows = page.accepted_rows()?;
        let sidecar_streams = self.sidecar_streams_in_rows(rows);
        let mut next = self.cached.verified_sidecar_history.clone();
        for row in rows {
            let commit = row.commit();
            if !sidecar_streams.contains(&commit.stream_ref) {
                continue;
            }
            let key = serde_json::to_string(&commit.stream_ref).map_err(|e| e.to_string())?;
            let rows = next.entry(key).or_default();
            match rows
                .binary_search_by_key(&commit.stream_position, |row| row.commit().stream_position)
            {
                Ok(index) => {
                    if rows[index].commit() != commit {
                        return Err("Sidecar replay forks a held Commit coordinate".into());
                    }
                    match (&rows[index], row) {
                        (CommittedEventView::Full(old), CommittedEventView::Full(new))
                            if old != new =>
                        {
                            return Err("Sidecar replay changes a held Event".into());
                        }
                        _ => rows[index] = row.clone(),
                    }
                }
                Err(index) => rows.insert(index, row.clone()),
            }
        }
        let changed = usize::from(next != self.cached.verified_sidecar_history);
        self.cached.verified_sidecar_history = next;
        Ok(changed)
    }

    /// The private capability can only be constructed after the signed
    /// complete Snapshot and its nonce-bound authority cut have verified.
    pub(crate) fn install_verified_sidecar_current(
        &mut self,
        proof: &crate::realm_events_engine::VerifiedCurrentSnapshot,
    ) -> Result<usize, String> {
        if proof.snapshot().sidecar_history_definition().is_err() {
            return Ok(0);
        }
        self.install_sidecar_current_original(proof.snapshot())
    }

    pub(crate) fn install_own_station_sidecar_current(
        &mut self,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            StreamRef,
            arkret_sdk::RealmStateSnapshot,
        >,
    ) -> Result<usize, String> {
        let incoming = response.value().map_err(|e| e.to_string())?;
        if self.active_authority().as_ref() != Some(response.session().account_id()) {
            return Err("own-Station current belongs to a different account store".into());
        }
        garth::own_station_results::consume_bound_snapshot(
            response,
            &StreamRef::Realm {
                realm_id: private_stream(incoming)?.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
        self.install_sidecar_current_original(incoming)
    }

    fn install_sidecar_current_original(
        &mut self,
        incoming: &arkret_sdk::RealmStateSnapshot,
    ) -> Result<usize, String> {
        let id = private_stream(incoming)?;
        let watermark = self
            .next_sidecar_current_watermark(incoming)
            .map_err(|error| error.to_string())?;
        let changed = usize::from(
            self.cached
                .verified_sidecar_current
                .get(id.as_str())
                .map(|snapshot| &**snapshot)
                != Some(incoming),
        );
        self.cached
            .verified_sidecar_current_watermarks
            .insert(id.to_string(), watermark);
        self.cached
            .verified_sidecar_current
            .insert(id.to_string(), incoming.clone().into());
        Ok(changed)
    }

    /// Check immediately before arming a publication, without adopting any
    /// bytes. A superseded response needs a fresh read; a fork stays terminal.
    pub(crate) fn require_sidecar_current_not_superseded(
        &mut self,
        incoming: &arkret_sdk::RealmStateSnapshot,
    ) -> anyhow::Result<()> {
        if incoming.sidecar_history_definition().is_err() {
            return Ok(());
        }
        self.next_sidecar_current_watermark(incoming).map(|_| ())
    }

    fn next_sidecar_current_watermark(
        &mut self,
        incoming: &arkret_sdk::RealmStateSnapshot,
    ) -> anyhow::Result<super::types::ObservedSidecarCurrentWatermark> {
        self.ensure_cached_loaded();
        let id = private_stream(incoming).map_err(anyhow::Error::msg)?;
        let prior = self
            .cached
            .verified_sidecar_current_watermarks
            .get(id.as_str())
            .cloned()
            .unwrap_or_default();
        let mut generation = prior.governance_generation;
        let mut observed = prior
            .stream_heads
            .into_iter()
            .map(|head| (head.stream_ref.clone(), head))
            .collect::<std::collections::BTreeMap<_, _>>();
        // Seed old stores from their held original without inventing a prefix.
        if let Some(old) = self.cached.verified_sidecar_current.get(id.as_str()) {
            generation = generation.max(old.governance_generation);
            for head in &old.visible_stream_heads {
                if observed
                    .get(&head.stream_ref)
                    .is_none_or(|known| known.stream_position < head.stream_position)
                {
                    observed.insert(head.stream_ref.clone(), head.clone());
                }
            }
        }
        anyhow::ensure!(
            incoming.governance_generation >= generation,
            "Sidecar current regresses a previously observed governance generation"
        );
        generation = incoming.governance_generation;
        let mut superseded = false;
        for head in &incoming.visible_stream_heads {
            if let Some(known) = observed.get(&head.stream_ref) {
                anyhow::ensure!(
                    head.stream_position != known.stream_position
                        || head.commit_id == known.commit_id,
                    "Sidecar current forks a previously observed hidden stream"
                );
                superseded |= head.stream_position < known.stream_position;
            }
            observed.insert(head.stream_ref.clone(), head.clone());
        }
        if superseded {
            return Err(super::current_index::CurrentCutSuperseded.into());
        }
        Ok(super::types::ObservedSidecarCurrentWatermark {
            audience: prior.audience,
            governance_generation: generation,
            stream_heads: observed.into_values().collect(),
        })
    }

    pub(crate) fn invalidate_sidecar_current(&mut self, sidecar: Option<&str>) {
        self.ensure_cached_loaded();
        self.suspend_sidecar_audience(sidecar);
        match sidecar {
            Some(sidecar) => {
                self.sidecar_replicas.replicas.remove(sidecar);
                self.cached.verified_sidecar_current.remove(sidecar);
            }
            None => {
                self.sidecar_replicas.replicas.clear();
                self.cached.verified_sidecar_current.clear()
            }
        }
    }

    /// Completeness is checked against the independent signed current head.
    /// A verified suffix, withheld row or an old current cut is not a fold.
    pub(crate) fn verified_sidecar_inputs(
        &self,
        sidecar: &str,
    ) -> anyhow::Result<(
        RealmStateSnapshot,
        BTreeMap<String, Vec<arkret_sdk::CommittedEventFullView>>,
    )> {
        let snapshot = self.with_unoverlaid_account_fields(|state| {
            state
                .verified_sidecar_current
                .get(sidecar)
                .map(|snapshot| (**snapshot).clone())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Sidecar exchange current requires a verified signed current cut"
                    )
                })
        })?;
        let histories = self.sidecar_history_at_snapshot(&snapshot)?;
        Ok((snapshot, histories))
    }

    /// Select a complete verified prefix at an independently authenticated cut.
    /// Later accepted rows remain cached, but cannot enter this cut's fold.
    pub(crate) fn sidecar_history_at_snapshot(
        &self,
        snapshot: &RealmStateSnapshot,
    ) -> anyhow::Result<BTreeMap<String, Vec<arkret_sdk::CommittedEventFullView>>> {
        let mut histories = BTreeMap::new();
        for head in &snapshot.visible_stream_heads {
            if let StreamRef::Realm {
                realm_id: sidecar_id,
                ..
            } = &head.stream_ref
            {
                histories.insert(
                    sidecar_id.to_string(),
                    self.sidecar_history_through_head(snapshot, head)?,
                );
            }
        }
        Ok(histories)
    }

    /// Validate just one retained prefix against the independently frozen cut.
    /// This local check never proves that the new session re-admitted its rows.
    pub(crate) fn sidecar_history_through_head(
        &self,
        snapshot: &RealmStateSnapshot,
        head: &arkret_sdk::CommitStreamHead,
    ) -> anyhow::Result<Vec<arkret_sdk::CommittedEventFullView>> {
        self.sidecar_history_prefix(snapshot, head, true)
    }

    pub(crate) fn has_complete_sidecar_prefix(
        &self,
        snapshot: &RealmStateSnapshot,
        head: &arkret_sdk::CommitStreamHead,
    ) -> bool {
        self.sidecar_history_prefix(snapshot, head, false).is_ok()
    }

    fn sidecar_history_prefix(
        &self,
        snapshot: &RealmStateSnapshot,
        head: &arkret_sdk::CommitStreamHead,
        collect_rows: bool,
    ) -> anyhow::Result<Vec<arkret_sdk::CommittedEventFullView>> {
        anyhow::ensure!(
            matches!(head.stream_ref, StreamRef::Realm { .. }) && private_stream(snapshot).is_ok(),
            "Sidecar prefix has another scope"
        );
        let cap = snapshot
            .visible_stream_heads
            .iter()
            .find(|cap| cap.stream_ref == head.stream_ref)
            .ok_or_else(|| anyhow::anyhow!("Sidecar prefix is absent from current"))?;
        anyhow::ensure!(
            head.stream_position <= cap.stream_position
                && (head.stream_position != cap.stream_position || head.commit_id == cap.commit_id),
            "Sidecar prefix exceeds or forks current"
        );
        anyhow::ensure!(
            snapshot
                .retention_and_history_floor
                .stream_floors
                .iter()
                .find(|floor| floor.stream_ref == head.stream_ref)
                .is_some_and(|floor| floor.oldest_position == 0),
            "Complete Sidecar prefix is below the current readable floor"
        );
        self.with_unoverlaid_account_fields(|state| {
            let key = serde_json::to_string(&head.stream_ref)?;
            let rows = state.verified_sidecar_history.get(&key).ok_or_else(|| {
                anyhow::anyhow!("Sidecar exchange current requires verified Sidecar Commit history")
            })?;
            let mut full_rows = Vec::new();
            let mut previous = None;
            let mut last_position = None;
            for (position, row) in rows.iter().enumerate() {
                if row.commit().stream_position > head.stream_position {
                    break;
                }
                let CommittedEventView::Full(full) = row else {
                    anyhow::bail!("Sidecar exchange history contains an undisclosed Event");
                };
                anyhow::ensure!(
                    full.commit.stream_ref == head.stream_ref
                        && full.commit.stream_position == u64::try_from(position)?
                        && full.commit.previous_commit_ref == previous
                        && full.commit.event_ref == full.event.event_id
                        && full.event.stream_ref()? == head.stream_ref,
                    "Sidecar exchange history is not a complete native Commit chain"
                );
                previous = Some(full.commit.commit_id.clone());
                last_position = Some(full.commit.stream_position);
                if collect_rows {
                    full_rows.push(full.clone());
                }
            }
            anyhow::ensure!(
                previous.as_ref() == Some(&head.commit_id)
                    && last_position == Some(head.stream_position),
                "Sidecar exchange history and signed current head differ"
            );
            Ok(full_rows)
        })
    }

    pub(crate) fn has_pending_sidecar_history(&self, realm: &str) -> bool {
        self.with_unoverlaid_account_fields(|state| {
            state
                .verified_sidecar_current
                .get(realm)
                .is_some_and(|snapshot| {
                    snapshot
                        .visible_stream_heads
                        .iter()
                        .any(|head| matches!(head.stream_ref, StreamRef::Realm { .. }))
                        && self.sidecar_history_at_snapshot(snapshot).is_err()
                })
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn own_station_current_only_hidden_stream_watermark_survives_reopen_and_rejects_lower_or_fork()
     {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("private-current.json");
        let account = crate::test_support::AccountFixture::new("did:web:alice.example")
            .station("ak:did_core:web:station.example")
            .build();
        let mut store = LocalStateStore::with_path(path.clone());
        store.switch_active_account(&account).unwrap();
        use crate::realm_events_engine::private_cut;
        let (initial, _) = private_cut(2);
        let (lower, _) = private_cut(1);
        let (forward, _) = private_cut(3);
        let sidecar_stream = initial.visible_stream_heads[0].stream_ref.clone();
        let sidecar = private_stream(&initial).unwrap().clone();
        let mut fork = initial.clone();
        let wrong = arkret_sdk::StreamCommitId::from_digest([100; 32]);
        fork.visible_stream_heads[0].commit_id = wrong.clone();
        fork.history_basis.as_mut().unwrap().anchor_commit_ref = wrong.clone();
        let arkret_sdk::CurrentState::Value { revision, .. } =
            fork.current_state_entries.last_mut().unwrap();
        revision.commit_id = wrong;
        crate::test_support::committed_event::FixtureStation::did_web().sign_snapshot(&mut fork);
        let (client, server) = crate::transport::own_station_results::test_http::client(
            &account.authority,
            [initial, lower, fork, forward.clone()]
                .into_iter()
                .map(|s| serde_json::to_value(s).unwrap())
                .collect(),
        );
        let response = client.snapshot_head(&sidecar_stream).await.unwrap();
        store
            .verified_projection_transaction(|s| s.install_own_station_sidecar_current(&response))
            .unwrap();
        store.invalidate_sidecar_current(Some(sidecar.as_str()));
        assert!(
            store
                .load()
                .verified_sidecar_current
                .get(sidecar.as_str())
                .is_none()
        );
        // Original exact visible cut stays hidden; the held current watermark
        // is not allowed to become a history cursor or an authoring input.
        assert!(
            store
                .verified_commit_stream_cursor(&sidecar_stream)
                .unwrap()
                .is_none()
        );
        store.flush().unwrap();
        let mut reopened = LocalStateStore::with_path(path);
        reopened.switch_active_account(&account).unwrap();
        reopened.invalidate_sidecar_current(Some(sidecar.as_str()));
        let original = serde_json::to_value(reopened.load()).unwrap();
        for superseded in [true, false] {
            let response = client.snapshot_head(&sidecar_stream).await.unwrap();
            let refused = reopened
                .require_sidecar_current_not_superseded(response.value().unwrap())
                .unwrap_err();
            let classified = super::super::current_index::current_stage_error(refused);
            assert_eq!(
                matches!(classified, garth::Error::AuthorityCutBehind),
                superseded,
                "only an older cut retries; a fork remains terminal"
            );
            assert_eq!(serde_json::to_value(reopened.load()).unwrap(), original);
            assert!(
                reopened
                    .verified_projection_transaction(
                        |s| s.install_own_station_sidecar_current(&response)
                    )
                    .is_err()
            );
            assert_eq!(serde_json::to_value(reopened.load()).unwrap(), original);
        }
        let response = client.snapshot_head(&sidecar_stream).await.unwrap();
        reopened
            .verified_projection_transaction(|s| s.install_own_station_sidecar_current(&response))
            .unwrap();
        assert_eq!(
            reopened
                .load()
                .verified_sidecar_current
                .get(sidecar.as_str())
                .map(|snapshot| &**snapshot),
            Some(&forward)
        );
        assert!(
            reopened
                .verified_commit_stream_cursor(&sidecar_stream)
                .unwrap()
                .is_none()
        );
        server.join().unwrap();
    }
}
