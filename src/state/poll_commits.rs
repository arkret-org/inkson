//! Durable MessageCreate coordinates from a cryptographically verified scan.
//!
//! Only Garth's unforgeable `VerifiedScanPage` supplies original poll inputs.
//! The message-coordinate index is independent from the poll archive:
//! response history is retained so replay can rebuild the SDK partition reducer.

use super::*;

/// Re-evaluate local evidence on every projection. A Station winner remains
/// valid even if the receiving device cannot fetch its target.
#[derive(Debug, PartialEq, Eq)]
enum ReadTarget {
    TargetMissing,
    Redacted,
    Visible(u64),
}

fn discussion_read_target(
    state: &ClientLocalState,
    marker: &ReadMarkerRecord,
    stream: &arkret_sdk::StreamRef,
    scope: &arkret_sdk::ScopeRef,
    strand: &arkret_sdk::StrandId,
) -> ReadTarget {
    let target = &marker.body.position.event_id;
    let message = arkret_sdk::MessageId::from_event_id(target);
    if state.verified_poll_inputs.iter().any(|row| {
        row.event.kind == arkret_sdk::EventKind::MessageRedact
            && &row.accepted_ref.stream_ref == stream
            && &row.event.scope_ref == scope
            && row.event.payload.get("message_id").and_then(Value::as_str) == Some(message.as_str())
    }) {
        return ReadTarget::Redacted;
    }
    state
        .verified_message_commits
        .iter()
        .find(|input| {
            &input.accepted_ref.event_id == target
                && &input.accepted_ref.stream_ref == stream
                && &input.scope_ref == scope
                && &input.strand_id == strand
                && input.track_name == "discussion"
        })
        .map_or(ReadTarget::TargetMissing, |input| {
            ReadTarget::Visible(input.accepted_ref.stream_position)
        })
}

fn merge_verified_message_commits(
    next: &mut Vec<VerifiedMessageCommit>,
    pending: Vec<VerifiedMessageCommit>,
) -> Result<usize, String> {
    let mut changed = 0;
    for record in pending {
        if let Some(previous) = next
            .iter_mut()
            .find(|entry| entry.accepted_ref.event_id == record.accepted_ref.event_id)
        {
            if previous.reply_to.is_none() && record.reply_to.is_some() {
                let mut enriched = previous.clone();
                enriched.reply_to = record.reply_to.clone();
                if enriched == record {
                    *previous = record;
                    changed += 1;
                    continue;
                }
            }
            if previous != &record {
                return Err("conflicting verified MessageCreate coordinate".to_owned());
            }
            continue;
        }
        next.push(record);
        changed += 1;
    }
    // Coordinates remain durable for private read cursors and dormant Chats.
    // Global arrival-order eviction would silently erase their unread state.
    Ok(changed)
}

impl LocalStateStore {
    /// Retain a cryptographically verified shared page before any private
    /// timeline filtering. The caller owns the stream checkpoint transaction.
    pub fn ingest_verified_message_history(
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
        let originals_changed = self.stage_history_exchange_originals(page)?;
        let prior_private_history = self.cached.verified_sidecar_history.clone();
        let private_changes = self.ingest_verified_sidecar_history(page)?;
        let verified_changes = match self.ingest_verified_message_commits(page) {
            Ok(changed) => changed,
            Err(error) => {
                self.cached.verified_sidecar_history = prior_private_history;
                return Err(error);
            }
        };
        let events = page
            .accepted_rows()?
            .iter()
            .filter_map(|view| {
                if let arkret_sdk::CommittedEventView::Full(full) = view {
                    Some(garth::ClientEvent::Event(Box::new(full.event.clone())))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        // Account windows can advance the same stream checkpoint before the
        // per-Realm follower runs. Retain the complete signed structural
        // Events here as well: current ciphertext alone cannot establish the
        // sender, scope or AAD used by authenticated metadata decryption.
        // Only the already accepted Full rows above reach this shared funnel.
        let changes = originals_changed
            + private_changes
            + verified_changes
            + crate::sync_engine::ingest_message_events(self, "", &events)
            + crate::sync_engine::ingest_kanban_events(self, "", &events);
        // Structural originals need their accepted coordinates as well as the
        // Event. Never derive Calendar revision order from reception time.
        let mut coordinates_changed = false;
        for row in page.accepted_rows()? {
            let arkret_sdk::CommittedEventView::Full(full) = row else {
                continue;
            };
            coordinates_changed |= self.retire_terminal_call_epoch(&full.event)?;
            let list_create = full.event.kind == arkret_sdk::EventKind::SpaceCreate
                && full
                    .event
                    .payload
                    .get("object")
                    .and_then(|object| object["kind"].as_str())
                    == Some("list");
            if !list_create
                && !matches!(
                    full.event.kind,
                    arkret_sdk::EventKind::StrandCreate | arkret_sdk::EventKind::StrandUpdate
                )
            {
                continue;
            }
            let original = serde_json::to_value(&full.event).map_err(|error| error.to_string())?;
            if let Some(record) = self
                .cached
                .raw_operations
                .iter_mut()
                // Accepted authoring rows retain their holder-local operation
                // key. Bind provenance to the exact signed original instead.
                .find(|record| record.payload.get("event") == Some(&original))
                && let Some(payload) = record.payload.as_object_mut()
            {
                if list_create {
                    if record.operation_id != full.event.event_id.as_str() {
                        coordinates_changed |=
                            super::to_device_raw::set_kanban_display_commit(payload, &full.commit);
                    }
                    continue;
                }
                let commit =
                    serde_json::to_value(&full.commit).map_err(|error| error.to_string())?;
                if payload.get("accepted_commit") != Some(&commit) {
                    payload.insert("accepted_commit".to_owned(), commit);
                    coordinates_changed = true;
                }
            }
        }
        if coordinates_changed {
            self.flush()
                .map_err(|error| format!("persist structural Commit coordinates: {error}"))?;
        }
        Ok(changes + usize::from(coordinates_changed))
    }

    fn stage_history_exchange_originals(
        &mut self,
        page: &impl crate::transport::own_station_results::AcceptedPageRows,
    ) -> Result<usize, String> {
        use arkret_event_draft::EventContentEnvelopesExt as _;
        let mut next = self.cached.history_exchange_originals.clone();
        let mut changed = 0;
        for row in page.accepted_rows()? {
            let arkret_sdk::CommittedEventView::Full(full) = row else {
                continue;
            };
            let control = matches!(
                full.event.kind,
                arkret_sdk::EventKind::MlsHistoryRequest | arkret_sdk::EventKind::MlsHistoryGrant
            );
            let encrypted = full
                .event
                .event_content_envelopes()
                .is_ok_and(|slots| !slots.is_empty());
            let attachment =
                arkret_event_draft::event_plain_content_blocks(&full.event).is_ok_and(|blocks| {
                    blocks.iter().any(|(path, block)| {
                        arkret_event_draft::history_attachment_slots(block, path)
                            .is_ok_and(|slots| !slots.is_empty())
                    })
                });
            if !control && !encrypted && !attachment {
                continue;
            }
            if let Some(previous) = next.get(&full.event.event_id) {
                if &**previous != full {
                    return Err("history exchange original conflicts at one Event id".into());
                }
            } else {
                next.insert(full.event.event_id.clone(), full.clone().into());
                changed += 1;
            }
        }
        self.cached.history_exchange_originals = next;
        Ok(changed)
    }

    pub(crate) fn history_control_originals(
        &self,
        realm: &arkret_sdk::RealmId,
    ) -> Vec<arkret_sdk::CommittedEventFullView> {
        let state = self.load();
        state
            .history_exchange_originals
            .values()
            .filter(|full| {
                full.event.realm_id().as_ref() == Some(realm)
                    && matches!(
                        full.event.kind,
                        arkret_sdk::EventKind::MlsHistoryRequest
                            | arkret_sdk::EventKind::MlsHistoryGrant
                    )
            })
            .map(|full| (**full).clone())
            .collect()
    }

    pub(crate) fn verified_commit_stream_cursor(
        &self,
        stream_ref: &arkret_sdk::StreamRef,
    ) -> Result<Option<arkret_sdk::CommitStreamHead>, String> {
        let key = serde_json::to_string(stream_ref).map_err(|error| error.to_string())?;
        Ok(self
            .load()
            .verified_commit_stream_cursors
            .get(&key)
            .cloned())
    }

    #[cfg(test)]
    pub(crate) fn save_verified_commit_stream_cursor(
        &mut self,
        stream_ref: &arkret_sdk::StreamRef,
        head: arkret_sdk::CommitStreamHead,
    ) -> Result<(), String> {
        let key = serde_json::to_string(stream_ref).map_err(|error| error.to_string())?;
        self.ensure_cached_loaded();
        if &head.stream_ref != stream_ref {
            return Err("verified stream cursor belongs to another stream".to_owned());
        }
        let previous = self
            .cached
            .verified_commit_stream_cursors
            .insert(key.clone(), head);
        if let Err(error) = self.flush() {
            match previous {
                Some(previous) => {
                    self.cached
                        .verified_commit_stream_cursors
                        .insert(key, previous);
                }
                None => {
                    self.cached.verified_commit_stream_cursors.remove(&key);
                }
            }
            return Err(format!("persist verified commit stream cursor: {error}"));
        }
        Ok(())
    }

    /// Refuse an in-flight read overtaken by a separately verified checkpoint.
    /// The caller checks this immediately before its synchronous transaction,
    /// preserving the typed retry without changing any retained coordinate.
    pub(crate) fn isolated_heads(&self) -> Vec<arkret_sdk::CommitStreamHead> {
        self.load()
            .degraded_streams
            .values()
            .map(|row| row.pending_target_head.clone())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn has_quarantined_deliveries(&self) -> bool {
        self.load()
            .degraded_streams
            .values()
            .any(|row| !row.pending_deliveries.is_empty())
    }

    pub(crate) fn stream_frozen(&self, stream: &arkret_sdk::StreamRef) -> bool {
        self.load().degraded_streams.values().any(|row| {
            row.reason == "equivocation" && &row.pending_target_head.stream_ref == stream
        })
    }

    pub(crate) fn freeze_verified_fork(
        &mut self,
        fork: &arkret_sdk::CommitStreamHead,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let key = serde_json::to_string(&fork.stream_ref).map_err(|e| e.to_string())?;
        let old = self
            .cached
            .verified_commit_stream_cursors
            .get(&key)
            .filter(|old| {
                old.stream_position == fork.stream_position && old.commit_id != fork.commit_id
            })
            .cloned()
            .ok_or("fork requires two verified commits at the same position")?;
        tracing::error!(stream = ?fork.stream_ref, position = fork.stream_position, "Conflicting verified commits, stream writes frozen");
        let pending_deliveries = self
            .cached
            .degraded_streams
            .get(&key)
            .map(|row| row.pending_deliveries.clone())
            .unwrap_or_default();
        self.cached.degraded_streams.insert(
            key,
            super::types::DegradedStream {
                pending_deliveries,
                reason: "equivocation".into(),
                last_valid_head: Some(old),
                pending_target_head: fork.clone(),
            },
        );
        Ok(())
    }

    pub(crate) fn stage_stream_isolation(
        &mut self,
        blocked: &std::collections::BTreeMap<arkret_sdk::StreamRef, arkret_sdk::CommitStreamHead>,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        for (stream, target) in blocked {
            let key = serde_json::to_string(stream).map_err(|e| e.to_string())?;
            if let Some(old) = self.cached.degraded_streams.get(&key) {
                if old.reason == "equivocation"
                    || old.pending_target_head.stream_position >= target.stream_position
                {
                    continue;
                }
            }
            let last_valid_head = self
                .cached
                .verified_commit_stream_cursors
                .get(&key)
                .cloned();
            let pending_deliveries = self
                .cached
                .degraded_streams
                .get(&key)
                .map(|row| row.pending_deliveries.clone())
                .unwrap_or_default();
            self.cached.degraded_streams.insert(
                key,
                super::types::DegradedStream {
                    pending_deliveries,
                    reason: "stream_resync_required".into(),
                    last_valid_head,
                    pending_target_head: target.clone(),
                },
            );
        }
        Ok(())
    }

    pub(crate) fn resolve_stream_isolation(
        &mut self,
        head: &arkret_sdk::CommitStreamHead,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let key = serde_json::to_string(&head.stream_ref).map_err(|e| e.to_string())?;
        if self
            .cached
            .degraded_streams
            .get(&key)
            .is_some_and(|row| row.reason != "equivocation" && row.pending_target_head == *head)
        {
            let row = self
                .cached
                .degraded_streams
                .remove(&key)
                .ok_or("missing isolated stream")?;
            // The enclosing projection transaction rolls this removal back if
            // the restored journal conflicts, overflows or cannot be persisted.
            let deliveries = row
                .pending_deliveries
                .into_values()
                .map(serde_json::from_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            self.ingest_recipient_deliveries(&deliveries)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(crate) fn require_own_station_checkpoint_current(
        &mut self,
        client: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
        replica: &garth::own_station_results::OwnStationReplica,
        stream_ref: &arkret_sdk::StreamRef,
    ) -> anyhow::Result<()> {
        client.check_session()?;
        anyhow::ensure!(
            self.active_authority().as_ref() == Some(client.session()?.account_id()),
            "own-Station checkpoint changed the complete account store"
        );
        let head = replica
            .head(stream_ref)
            .ok_or_else(|| anyhow::anyhow!("own-Station replay has no accepted head"))?;
        anyhow::ensure!(
            &head.stream_ref == stream_ref,
            "own-Station checkpoint changed stream"
        );
        let key = serde_json::to_string(stream_ref)?;
        self.ensure_cached_loaded();
        if let Some(old) = self.cached.verified_commit_stream_cursors.get(&key) {
            anyhow::ensure!(
                old.stream_ref == head.stream_ref,
                "own-Station checkpoint changed stream"
            );
            if head.stream_position < old.stream_position {
                return Err(super::current_index::CurrentCutSuperseded.into());
            }
            anyhow::ensure!(
                head.stream_position != old.stream_position || head.commit_id == old.commit_id,
                "own-Station checkpoint forks the durable stream"
            );
        }
        Ok(())
    }

    /// Only the complete verified ordinary founding prefix may initialize a
    /// stream without a read. Never regress a stream advanced during recovery.
    pub(crate) fn install_founding_view(
        &mut self,
        view: crate::current_projection::RealmCurrentView,
        commits: &[arkret_wire::StreamCommit],
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        let tail = commits
            .last()
            .ok_or_else(|| anyhow::anyhow!("empty founding receipt"))?;
        let key = serde_json::to_string(&tail.stream_ref)?;
        if let Some(old) = self.cached.verified_commit_stream_cursors.get(&key) {
            if old.stream_position > tail.stream_position {
                return Ok(());
            }
            anyhow::ensure!(
                commits
                    .get(old.stream_position as usize)
                    .is_some_and(|c| c.commit_id == old.commit_id),
                "conflicting founding prefix"
            );
        }
        if self.realm_detail_invalidated(&view.realm_id)
            || self
                .realm_authority_basis(&view.realm_id)
                .is_some_and(|basis| basis.current_generation > 0)
            || self.current_product_view().is_some_and(|current| {
                current.realm_id == view.realm_id
                    && (current.complete_cut
                        || current.realm_stream_position > view.realm_stream_position)
            })
        {
            return Ok(());
        }
        self.install_product_view_with_read_grants(view, None)?;
        self.cached.verified_commit_stream_cursors.insert(
            key.clone(),
            arkret_wire::CommitStreamHead {
                stream_ref: tail.stream_ref.clone(),
                stream_position: tail.stream_position,
                commit_id: tail.commit_id.clone(),
            },
        );
        self.cached
            .verified_commit_stream_anchors
            .insert(key, tail.clone().into());
        self.flush()?;
        Ok(())
    }

    /// Store a genuine own-Station replay checkpoint. A snapshot head alone
    /// never establishes this state; the replica admitted a complete original
    /// prefix, re-admitted the exact durable original, or verified the exact
    /// original at its installed current cut for limited-history live bootstrap.
    /// That last case establishes no historical prefix or displayed history.
    pub(crate) fn stage_own_station_commit_stream_checkpoint(
        &mut self,
        client: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
        replica: &garth::own_station_results::OwnStationReplica,
        stream_ref: &arkret_sdk::StreamRef,
        pages: &[garth::own_station_results::OwnStationScanPage],
    ) -> Result<(), String> {
        client.check_session().map_err(|e| e.to_string())?;
        if self.active_authority().as_ref()
            != Some(client.session().map_err(|e| e.to_string())?.account_id())
        {
            return Err("own-Station checkpoint changed the complete account store".into());
        }
        let head = replica
            .head(stream_ref)
            .ok_or("own-Station replay has no accepted head")?;
        if self.stream_frozen(stream_ref) {
            return Err("verified stream fork".into());
        }
        let mut anchor = None;
        let mut originals = BTreeMap::new();
        for page in pages {
            if page.session() != client.session().map_err(|e| e.to_string())? {
                return Err(
                    "own-Station checkpoint pages belong to a different live session".into(),
                );
            }

            for row in page.rows().map_err(|e| e.to_string())? {
                let commit = row.commit();
                if commit.stream_ref == head.stream_ref
                    && originals
                        .insert(commit.stream_position, commit)
                        .is_some_and(|prior| prior != commit)
                {
                    return Err("own-Station checkpoint pages conflict at one position".into());
                }
                if commit.stream_ref == head.stream_ref
                    && commit.stream_position == head.stream_position
                    && commit.commit_id == head.commit_id
                {
                    anchor = Some(commit.clone().into());
                }
            }
        }
        let key = serde_json::to_string(stream_ref).map_err(|e| e.to_string())?;
        self.ensure_cached_loaded();
        if let Some(old) = self.cached.verified_commit_stream_cursors.get(&key)
            && (old.stream_ref != head.stream_ref
                || head.stream_position < old.stream_position
                || (head.stream_position == old.stream_position && head.commit_id != old.commit_id))
        {
            return Err("own-Station checkpoint regresses or forks the durable stream".into());
        }

        // A separately admitted window can begin above the live checkpoint.
        // Its basis authenticates that window, not the intervening downloaded
        // tail. Keep the live position until actual pages bridge every gap.
        if let Some(old) = self.cached.verified_commit_stream_cursors.get(&key)
            && old.stream_position < head.stream_position
        {
            let mut position = old.stream_position;
            let mut predecessor = &old.commit_id;
            while position < head.stream_position {
                let next = position
                    .checked_add(1)
                    .ok_or("own-Station checkpoint position overflow")?;
                let Some(commit) = originals.get(&next) else {
                    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                    tracing::warn!(
                        stored_position = old.stream_position,
                        candidate_position = head.stream_position,
                        "Ordinary live checkpoint waits for its continuous history"
                    );
                    return Ok(());
                };
                if commit.previous_commit_ref.as_ref() != Some(predecessor) {
                    return Err(
                        "own-Station checkpoint history forks its durable predecessor".into(),
                    );
                }
                position = next;
                predecessor = &commit.commit_id;
            }
            if predecessor != &head.commit_id {
                return Err("own-Station checkpoint differs from its installed history".into());
            }
        }

        if let Some(previous) = self
            .cached
            .verified_commit_stream_cursors
            .get(&key)
            .cloned()
        {
            self.advance_direct_branches(&previous, head, pages)?;
        }
        if anchor.is_none() {
            anchor = self
                .cached
                .verified_commit_stream_anchors
                .get(&key)
                .filter(|a| {
                    a.stream_ref == head.stream_ref
                        && a.stream_position == head.stream_position
                        && a.commit_id == head.commit_id
                })
                .cloned();
        }
        self.cached
            .verified_commit_stream_cursors
            .insert(key.clone(), head.clone());
        if let Some(anchor) = anchor {
            self.cached
                .verified_commit_stream_anchors
                .insert(key, anchor);
            self.pin_pending_direct_starts(head);
        } else {
            self.cached.verified_commit_stream_anchors.remove(&key);
        }
        Ok(())
    }

    /// Stage verified coordinates in the account record transaction. On wasm,
    /// the caller must await `begin_durable_flush()` before ACKing the scan
    /// cursor: `flush()` alone only enqueues the IndexedDB write.
    pub(crate) fn ingest_verified_message_commits(
        &mut self,
        page: &impl crate::transport::own_station_results::AcceptedPageRows,
    ) -> Result<usize, String> {
        if page
            .accepted_account()
            .is_some_and(|account| self.active_authority().as_ref() != Some(account))
        {
            return Err("ordinary accepted page belongs to another account store".into());
        }
        let rows = page.accepted_rows()?;
        let sidecar_streams = self.sidecar_streams_in_rows(rows);
        let mut pending = Vec::new();
        let mut genesis_roles = BTreeMap::new();
        for view in rows {
            let arkret_sdk::CommittedEventView::Full(full) = view else {
                continue;
            };
            if full.event.kind == arkret_sdk::EventKind::RealmCreate
                && let Ok(payload) = serde_json::to_value(&full.event.payload)
                    .and_then(serde_json::from_value::<arkret_sdk::RealmCreatePayload>)
            {
                let realm = arkret_sdk::RealmId::from_event_id(&full.event.event_id);
                if full.commit.stream_position != 0
                    || full.event.realm_id().as_ref() != Some(&realm)
                    || full.commit.realm_id() != Some(&realm)
                    || full.commit.event_ref != full.event.event_id
                    || full.commit.previous_commit_ref.is_some()
                    || full.commit.stream_ref
                        != (arkret_sdk::StreamRef::Realm {
                            realm_id: realm.clone(),
                        })
                    || full.event.scope_ref != arkret_sdk::ScopeRef::RealmGenesis
                {
                    return Err("verified Realm genesis has inconsistent coordinates".to_owned());
                }
                payload
                    .object
                    .validate()
                    .map_err(|error| error.to_string())?;
                let role = (payload.object.purpose == arkret_sdk::RealmPurpose::DirectConversation)
                    .then_some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation);
                genesis_roles.insert(realm.to_string(), role);
            }
            if full.event.kind != arkret_sdk::EventKind::MessageCreate {
                continue;
            }
            if sidecar_streams.contains(&full.commit.stream_ref) {
                continue;
            }
            let commit = &full.commit;
            let event = &full.event;
            if commit.event_ref != event.event_id
                || event.stream_ref().as_ref().ok() != Some(&commit.stream_ref)
                || !matches!(
                    (&commit.stream_ref, &event.scope_ref),
                    (
                        arkret_sdk::StreamRef::Realm { realm_id: committed },
                        arkret_sdk::ScopeRef::Realm { realm_id: signed },
                    ) if committed == signed
                )
            {
                return Err("verified message Commit and Event coordinates differ".to_owned());
            }
            let payload: arkret_sdk::MessageCreatePayload = serde_json::to_value(&event.payload)
                .and_then(serde_json::from_value)
                .map_err(|error| format!("verified MessageCreate payload is invalid: {error}"))?;
            pending.push(VerifiedMessageCommit {
                reply_to: payload
                    .reply_to_id
                    .and_then(|id| arkret_sdk::MessageId::new(id).ok()),
                accepted_ref: arkret_sdk::CommittedEventRef {
                    event_id: event.event_id.clone(),
                    commit_id: commit.commit_id.clone(),
                    stream_ref: commit.stream_ref.clone(),
                    stream_position: commit.stream_position,
                },
                actor_id: event.actor_id.clone(),
                scope_ref: event.scope_ref.clone(),
                strand_id: payload.strand_id,
                track_name: payload.track_name,
            });
        }
        self.ensure_cached_loaded();
        let prior_inputs = self.cached.verified_poll_inputs.clone();
        let prior_prefixes = self.cached.verified_poll_prefixes.clone();
        let prior_roles = self.cached.realm_collaboration_roles.clone();
        merge_verified_poll_page(
            &mut self.cached.verified_poll_inputs,
            &mut self.cached.verified_poll_prefixes,
            rows,
            &sidecar_streams,
        )?;
        for (realm, role) in genesis_roles {
            match role {
                Some(role) => {
                    self.cached.realm_collaboration_roles.insert(realm, role);
                }
                None => {
                    self.cached.realm_collaboration_roles.remove(&realm);
                }
            }
        }
        match self.persist_verified_message_commits(pending) {
            Ok(changed) => Ok(changed
                + usize::from(self.cached.verified_poll_inputs != prior_inputs)
                + usize::from(self.cached.verified_poll_prefixes != prior_prefixes)
                + usize::from(self.cached.realm_collaboration_roles != prior_roles)),
            Err(error) => {
                self.cached.verified_poll_inputs = prior_inputs;
                self.cached.verified_poll_prefixes = prior_prefixes;
                self.cached.realm_collaboration_roles = prior_roles;
                Err(error)
            }
        }
    }

    fn persist_verified_message_commits(
        &mut self,
        pending: Vec<VerifiedMessageCommit>,
    ) -> Result<usize, String> {
        self.ensure_cached_loaded();
        let mut next = self.cached.verified_message_commits.clone();
        let changed = merge_verified_message_commits(&mut next, pending)?;
        if changed == 0 {
            // A wasm queue can report a later IndexedDB failure after the
            // in-memory index changed. Re-enqueue exact replay so a caller
            // can retry its durable barrier before moving the scan cursor.
            self.flush()
                .map_err(|error| format!("persist verified message Commits: {error}"))?;
            return Ok(0);
        }
        let previous = std::mem::replace(&mut self.cached.verified_message_commits, next);
        if let Err(error) = self.flush() {
            self.cached.verified_message_commits = previous;
            return Err(format!("persist verified message Commits: {error}"));
        }
        Ok(changed)
    }

    #[cfg(test)]
    pub(crate) fn verified_message_commit(
        &self,
        event_id: &arkret_sdk::EventId,
    ) -> Option<VerifiedMessageCommit> {
        self.load()
            .verified_message_commits
            .into_iter()
            .find(|entry| &entry.accepted_ref.event_id == event_id)
    }

    pub(crate) fn verified_poll_inputs(&self) -> Vec<VerifiedPollInput> {
        self.load().verified_poll_inputs.into_inner()
    }

    /// Unread ordinary Chat messages come from accepted stream coordinates,
    /// independently of notification delivery or the currently visible Chat.
    pub(crate) fn direct_chat_unread_counts(
        &self,
        realm: &arkret_sdk::RealmId,
        actor: &arkret_sdk::ActorId,
        chats: &BTreeSet<arkret_sdk::StrandId>,
    ) -> BTreeMap<String, usize> {
        let snapshot = self.load();
        let stream = arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let blocked = crate::account_data::blocked_message_actor_ids(&self.client_blocklist());
        let mut cuts = BTreeMap::new();
        for strand in chats {
            let read_scope = read_scope_for_cursor(realm.as_str(), Some(strand.as_str()));
            let marker = snapshot
                .read_cursors
                .get(&read_cursor_key(realm.as_str(), &read_scope));
            let cut = match marker {
                None => None,
                Some(marker) => {
                    match discussion_read_target(&snapshot, marker, &stream, &scope, strand) {
                        ReadTarget::Visible(position) => Some(position),
                        ReadTarget::TargetMissing | ReadTarget::Redacted => continue,
                    }
                }
            };
            cuts.insert(strand.clone(), cut);
        }
        let mut counts = BTreeMap::new();
        for input in &snapshot.verified_message_commits {
            if input.scope_ref != scope
                || input.accepted_ref.stream_ref != stream
                || input.actor_id == *actor
                || blocked.contains(&input.actor_id.to_string())
            {
                continue;
            }
            if input.track_name != "discussion" {
                continue;
            }
            let Some(cut) = cuts.get(&input.strand_id) else {
                continue;
            };
            if cut.is_none_or(|position| input.accepted_ref.stream_position > position) {
                *counts.entry(input.strand_id.to_string()).or_default() += 1;
            }
        }
        counts
    }

    pub(crate) fn verified_poll_partition_complete(
        &self,
        stream: &arkret_sdk::StreamRef,
        poll_position: u64,
    ) -> bool {
        serde_json::to_string(stream)
            .ok()
            .and_then(|key| self.load().verified_poll_prefixes.get(&key).cloned())
            .is_some_and(|prefix| {
                prefix.contiguous
                    && prefix.start_position <= poll_position
                    && poll_position <= prefix.head.stream_position
                    && prefix
                        .non_full_positions
                        .range(poll_position..=prefix.head.stream_position)
                        .next()
                        .is_none()
            })
    }

    pub(crate) fn verified_commit_partition_complete_through(
        &self,
        stream: &arkret_sdk::StreamRef,
        start_position: u64,
        end_position: u64,
    ) -> bool {
        serde_json::to_string(stream)
            .ok()
            .and_then(|key| self.load().verified_poll_prefixes.get(&key).cloned())
            .is_some_and(|prefix| {
                prefix.contiguous
                    && prefix.start_position <= start_position
                    && start_position <= end_position
                    && end_position <= prefix.head.stream_position
                    && prefix
                        .non_full_positions
                        .range(start_position..=end_position)
                        .next()
                        .is_none()
            })
    }

    /// Return the earliest `stream_position > after_position` on `stream` whose
    /// authoritative `StreamCommit.committed_at` is strictly greater than
    /// `closes_at` (`committed_at > closes_at`). Includes non-poll commits on
    /// the same stream so `closes_at` auto-close evaluates the full stream.
    pub(crate) fn first_stream_commit_after_timestamp(
        &self,
        stream: &arkret_sdk::StreamRef,
        after_position: u64,
        closes_at: arkret_canonical::Timestamp,
    ) -> Option<u64> {
        let key = serde_json::to_string(stream).ok()?;
        let prefix = self.load().verified_poll_prefixes.get(&key).cloned()?;
        let next_pos = after_position.checked_add(1)?;
        prefix
            .commit_timestamps
            .range(next_pos..)
            .find_map(|(position, committed_at)| (*committed_at > closes_at).then_some(*position))
    }
}

// Private to the verified carrier adapter above. Tests exercise durable replay
// and conflict handling without constructing a public trust-token shortcut.
fn merge_verified_poll_page(
    inputs: &mut Vec<VerifiedPollInput>,
    prefixes: &mut imbl::OrdMap<String, VerifiedPollPrefix>,
    rows: &[arkret_sdk::CommittedEventView],
    sidecar_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
) -> Result<(), String> {
    let mut next_inputs = inputs.clone();
    let mut next_prefixes = prefixes.clone();
    for view in rows {
        let commit = view.commit();
        if sidecar_streams.contains(&commit.stream_ref) {
            continue;
        }
        let key = serde_json::to_string(&commit.stream_ref).map_err(|error| error.to_string())?;
        let full = matches!(view, arkret_sdk::CommittedEventView::Full(_));
        if !full {
            next_inputs.retain(|input| input.accepted_ref.event_id != commit.event_ref);
        }
        let previous = next_prefixes.get(&key);
        let extends = previous.is_some_and(|prefix| {
            prefix.contiguous
                && prefix.head.stream_position.checked_add(1) == Some(commit.stream_position)
                && commit.previous_commit_ref.as_ref() == Some(&prefix.head.commit_id)
        });
        let start_position = if extends {
            previous.map_or(commit.stream_position, |prefix| prefix.start_position)
        } else {
            commit.stream_position
        };
        // A verified re-scan starts at genesis and rebuilds continuity. Late
        // individual rows do not turn a newer verified prefix into a gap.
        let mut commit_timestamps = previous
            .map(|prefix| prefix.commit_timestamps.clone())
            .unwrap_or_default();
        if let Some(existing_at) = commit_timestamps.get(&commit.stream_position)
            && *existing_at != commit.committed_at
        {
            return Err("conflicting verified poll Commit timestamp".to_owned());
        }
        commit_timestamps.insert(commit.stream_position, commit.committed_at);
        let mut non_full_positions = previous
            .map(|prefix| prefix.non_full_positions.clone())
            .unwrap_or_default();
        if full {
            non_full_positions.remove(&commit.stream_position);
        } else {
            non_full_positions.insert(commit.stream_position);
        }
        if (commit.stream_position == 0
            && !previous.is_some_and(|prefix| {
                prefix.contiguous && prefix.start_position == 0 && prefix.head.stream_position > 0
            }))
            || previous.is_none_or(|prefix| commit.stream_position > prefix.head.stream_position)
        {
            next_prefixes.insert(
                key,
                VerifiedPollPrefix {
                    head: arkret_sdk::CommitStreamHead {
                        stream_ref: commit.stream_ref.clone(),
                        commit_id: commit.commit_id.clone(),
                        stream_position: commit.stream_position,
                    },
                    start_position,
                    contiguous: true,
                    non_full_positions,
                    commit_timestamps,
                },
            );
        } else if let Some(prefix) = next_prefixes.get_mut(&key) {
            prefix.non_full_positions = non_full_positions;
            prefix.commit_timestamps = commit_timestamps;
        }
        let arkret_sdk::CommittedEventView::Full(full) = view else {
            continue;
        };
        let event = &full.event;
        if !matches!(
            event.kind,
            arkret_sdk::EventKind::MessageCreate
                | arkret_sdk::EventKind::MessageRevise
                | arkret_sdk::EventKind::MessageRedact
                | arkret_sdk::EventKind::PollClose
                | arkret_sdk::EventKind::ModerationDecision
                | arkret_sdk::EventKind::ModerationDecisionLift
        ) {
            continue;
        }
        let record = VerifiedPollInput {
            accepted_ref: arkret_sdk::CommittedEventRef {
                event_id: event.event_id.clone(),
                commit_id: commit.commit_id.clone(),
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
            },
            event: event.clone(),
        };
        if let Some(previous) = next_inputs
            .iter()
            .find(|entry| entry.accepted_ref.event_id == record.accepted_ref.event_id)
        {
            if previous != &record {
                return Err("conflicting verified poll input".to_owned());
            }
        } else {
            if next_inputs.iter().any(|entry| {
                entry.accepted_ref.stream_ref == record.accepted_ref.stream_ref
                    && entry.accepted_ref.stream_position == record.accepted_ref.stream_position
            }) {
                return Err("conflicting verified poll Commit position".to_owned());
            }
            next_inputs.push(record);
        }
    }
    *inputs = next_inputs;
    *prefixes = next_prefixes;
    Ok(())
}

#[cfg(test)]
mod tests;
