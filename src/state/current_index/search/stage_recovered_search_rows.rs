use arkret_sdk::EventPayloadExt as _;

use super::*;

impl CurrentIndex {
    pub(in super::super) async fn stage_recovered_search_rows(
        &self,
        rows: &[arkret_sdk::CommittedEventView],
        committed: u64,
        suffix: &str,
        writes: &mut BTreeMap<String, Vec<u8>>,
        targets: &mut BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<()> {
        let incoming = arkret_sdk::sync::RealmSyncEntry {
            committed_events: Some(rows.to_vec()),
            ..Default::default()
        };
        self.stage_search_rows(&incoming, None, committed, suffix, writes, targets)
            .await?;
        self.stage_search_suffix(rows, committed, suffix, writes)
            .await
    }

    pub(in super::super) async fn stage_search_suffix(
        &self,
        rows: &[arkret_sdk::CommittedEventView],
        committed: u64,
        suffix: &str,
        writes: &mut BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<()> {
        // Only a verified, fully disclosed suffix is evidence of the last
        // carrier. A withheld row might itself have edited any earlier body.
        let Some(last) = rows.last().map(|v| v.commit()) else {
            return Ok(());
        };
        let mut successor: Option<&arkret_sdk::StreamCommit> = None;
        let mut count = 0;
        for row in rows.iter().rev() {
            let arkret_sdk::CommittedEventView::Full(full) = row else {
                break;
            };
            if let Some(next) = successor
                && (next.stream_ref != full.commit.stream_ref
                    || next.previous_commit_ref.as_ref() != Some(&full.commit.commit_id)
                    || full.commit.stream_position.checked_add(1) != Some(next.stream_position))
            {
                break;
            }
            successor = Some(&full.commit);
            count += 1;
        }
        let Some(first) = successor else {
            return Ok(());
        };
        let prefix = format!("{}search-suffix/{}/", self.prefix, hash(&last.stream_ref)?);
        let key = format!("{prefix}{suffix}");
        let previous: Option<SearchSuffix> = match writes.get(&key) {
            Some(bytes) => Some(serde_json::from_slice(bytes)?),
            None => self.latest(&prefix, committed).await?,
        };
        // A grant or other unrelated Event can advance the signed head.
        // Account recovery and the live reader can overlap. Preserve an
        // existing proof only at an exact predecessor or repeated commit;
        // never bridge a hidden row or discontinuity in this page.
        let (start, start_position) = previous
            .filter(|prior| {
                count == rows.len()
                    && prior.head.stream_ref == first.stream_ref
                    && prior.start_position <= first.stream_position
                    && ((first.previous_commit_ref.as_ref() == Some(&prior.head.commit_id)
                        && prior.head.stream_position.checked_add(1)
                            == Some(first.stream_position))
                        || rows.iter().any(|row| {
                            row.commit().commit_id == prior.head.commit_id
                                && row.commit().stream_position == prior.head.stream_position
                        }))
            })
            .map_or_else(
                || (first.commit_id.clone(), first.stream_position),
                |prior| (prior.start, prior.start_position),
            );
        let proof = SearchSuffix {
            start_position,
            start: start.clone(),
            head: arkret_sdk::CommitStreamHead {
                stream_ref: last.stream_ref.clone(),
                stream_position: last.stream_position,
                commit_id: last.commit_id.clone(),
            },
        };
        writes.insert(key, serde_json::to_vec(&proof)?);
        let mut seen = std::collections::BTreeSet::new();
        for row in rows.iter().rev().take(count) {
            let arkret_sdk::CommittedEventView::Full(full) = row else {
                break;
            };
            let Some(message) = target(full)? else {
                continue;
            };
            if !seen.insert(message.clone()) {
                continue;
            }
            let key = format!("{}search/{message}/{suffix}", self.prefix);
            let Some(bytes) = writes.get_mut(&key) else {
                continue;
            };
            let mut record: SearchRecord = serde_json::from_slice(bytes)?;
            if !record.redacted && record.revision.as_ref().or(record.create.as_ref()) == Some(full)
            {
                record.suffix_start = Some(start.clone());
                record.recovered = Some((full.commit.commit_id.clone(), last.commit_id.clone()));
                *bytes = serde_json::to_vec(&record)?;
            }
        }
        Ok(())
    }

    pub(super) async fn stage_search_disclosure(
        &self,
        event: &arkret_sdk::EventId,
        disclosure: SearchDisclosure,
        committed: u64,
        suffix: &str,
        writes: &mut BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<bool> {
        let prefix = format!("{}search-withheld/{event}/", self.prefix);
        let key = format!("{prefix}{suffix}");
        let staged: Option<SearchDisclosure> = writes
            .get(&key)
            .map(|bytes| serde_json::from_slice(bytes))
            .transpose()?;
        let previous: Option<SearchDisclosure> = match staged.as_ref() {
            Some(value) => Some(value.clone()),
            None => self.latest(&prefix, committed).await?,
        };
        let prior = previous.clone();
        let disclosure = match (previous, disclosure) {
            (
                Some(SearchDisclosure::Redacted { source_stream_ref }),
                SearchDisclosure::Redacted {
                    source_stream_ref: incoming,
                },
            ) => {
                anyhow::ensure!(
                    source_stream_ref == incoming,
                    "Event crop crosses its original stream"
                );
                SearchDisclosure::Redacted { source_stream_ref }
            }
            (Some(terminal @ SearchDisclosure::Redacted { .. }), _) => terminal,
            (_, terminal @ SearchDisclosure::Redacted { .. }) => terminal,
            (_, incoming @ SearchDisclosure::Disclosed { .. }) => {
                if matches!(staged, Some(SearchDisclosure::Withheld(true))) {
                    SearchDisclosure::Withheld(true)
                } else {
                    incoming
                }
            }
            (_, SearchDisclosure::Withheld(withheld)) => SearchDisclosure::Withheld(
                withheld || matches!(staged, Some(SearchDisclosure::Withheld(true))),
            ),
        };
        writes.insert(key, serde_json::to_vec(&disclosure)?);
        if matches!(disclosure, SearchDisclosure::Disclosed { .. }) {
            return Ok(true);
        }
        match prior {
            Some(SearchDisclosure::Disclosed { message }) => {
                self.scrub_search_source(&message, event, committed, suffix, writes)
                    .await?
            }
            Some(SearchDisclosure::Withheld(false)) => {
                // Old disclosure rows stored only a boolean. Resolve those
                // once, in bounded pages. New rows carry their own locator.
                let prefix = format!("{}search-target/", self.prefix);
                let mut after = None;
                loop {
                    let page = self
                        .backend
                        .scan(&prefix, None, after.as_deref(), 32)
                        .await?;
                    for (_, row) in &page {
                        let message: MessageId = serde_json::from_slice(row)?;
                        self.scrub_search_source(&message, event, committed, suffix, writes)
                            .await?;
                    }
                    if page.len() < 32 {
                        break;
                    }
                    after = page.last().map(|(key, _)| key.clone());
                }
            }
            _ => {}
        }
        Ok(false)
    }

    async fn scrub_search_source(
        &self,
        message: &MessageId,
        event: &arkret_sdk::EventId,
        committed: u64,
        suffix: &str,
        writes: &mut BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<()> {
        let prefix = format!("{}search/{message}/", self.prefix);
        let key = format!("{prefix}{suffix}");
        let Some(mut record): Option<SearchRecord> = (match writes.get(&key) {
            Some(row) => Some(serde_json::from_slice(row)?),
            None => self.latest(&prefix, committed).await?,
        }) else {
            return Ok(());
        };
        if record
            .revision
            .as_ref()
            .is_some_and(|row| &row.event.event_id == event)
        {
            record.revision = None;
            record.suffix_start = None;
            record.recovered = None;
        } else if record
            .create
            .as_ref()
            .is_some_and(|row| &row.event.event_id == event)
        {
            record.create = None;
        } else {
            return Ok(());
        }
        writes.insert(key, serde_json::to_vec(&record)?);
        Ok(())
    }

    pub(in super::super) async fn stage_search_rows(
        &self,
        incoming: &arkret_sdk::sync::RealmSyncEntry,
        snapshot: Option<&arkret_sdk::RealmStateSnapshot>,
        committed: u64,
        suffix: &str,
        writes: &mut BTreeMap<String, Vec<u8>>,
        targets: &mut BTreeMap<String, Vec<u8>>,
    ) -> anyhow::Result<()> {
        for view in incoming.committed_events.iter().flatten() {
            let arkret_sdk::CommittedEventView::Full(full) = view else {
                self.stage_search_disclosure(
                    &view.commit().event_ref,
                    SearchDisclosure::Withheld(true),
                    committed,
                    suffix,
                    writes,
                )
                .await?;
                continue;
            };
            let Some(message) = target(full)? else {
                continue;
            };
            // Native Sidecar exchanges have their own private reducer. A public
            // Strand locator never makes their plaintext a shared search input.
            if !matches!(full.event.scope_ref, arkret_sdk::ScopeRef::Realm { .. }) {
                continue;
            }
            // Disclosure is a current read outcome, not a terminal redaction.
            // A newly verified Full can replace an older withheld outcome for
            // this exact Event. Within one installation, withheld wins in
            // either input order. Publication shares the candidate transaction;
            // the current authorization and revision gates still apply below.
            if !self
                .stage_search_disclosure(
                    &full.event.event_id,
                    SearchDisclosure::Disclosed {
                        message: message.clone(),
                    },
                    committed,
                    suffix,
                    writes,
                )
                .await?
                && full.event.kind != EventKind::MessageRedact
            {
                continue;
            }
            let prefix = format!("{}search/{}/", self.prefix, message);
            let key = format!("{prefix}{suffix}");
            let mut record: SearchRecord = match writes.get(&key) {
                Some(bytes) => serde_json::from_slice(bytes)?,
                None => self.latest(&prefix, committed).await?.unwrap_or_default(),
            };
            anyhow::ensure!(
                record
                    .redaction_stream
                    .as_ref()
                    .is_none_or(|stream| stream == &full.commit.stream_ref),
                "search original crosses a terminal redaction scope"
            );
            if let Some(create) = &record.create {
                anyhow::ensure!(
                    create.event.scope_ref == full.event.scope_ref
                        && create.commit.stream_ref == full.commit.stream_ref,
                    "search control crosses the target security scope"
                );
            }
            if let Some(revision) = &record.revision {
                anyhow::ensure!(
                    revision.event.scope_ref == full.event.scope_ref
                        && revision.commit.stream_ref == full.commit.stream_ref,
                    "search original crosses a retained revision scope"
                );
            }
            match full.event.kind {
                EventKind::MessageCreate => {
                    if let Some(old) = &record.create {
                        anyhow::ensure!(old == full, "search create changes an accepted original");
                    } else {
                        record.create = Some(full.clone());
                    }
                }
                EventKind::MessageRevise => {
                    if let Some(old) = &record.revision {
                        anyhow::ensure!(
                            old.commit.stream_ref == full.commit.stream_ref,
                            "search revision crosses streams"
                        );
                        if old.commit.stream_position == full.commit.stream_position {
                            anyhow::ensure!(old == full, "search revision forks its Commit");
                        }
                    }
                    if record
                        .revision
                        .as_ref()
                        .is_none_or(|old| old.commit.stream_position < full.commit.stream_position)
                    {
                        record.revision = Some(full.clone());
                    }
                }
                EventKind::MessageRedact => {
                    record.redacted = true;
                    record.redaction_stream = Some(full.commit.stream_ref.clone());
                }
                _ => unreachable!(),
            }
            if record.redacted {
                record.create = None;
                record.revision = None;
            }
            writes.insert(key, serde_json::to_vec(&record)?);
            targets.insert(
                format!("{}search-target/{message}", self.prefix),
                serde_json::to_vec(&message)?,
            );
        }
        // A snapshot may disclose the terminal current without returning the
        // redact Event. Fold even unchanged snapshot rows: the candidate may
        // have arrived later than its already installed redaction evidence.
        let rows = snapshot
            .map(|snapshot| snapshot.current_state_entries.as_slice())
            .or_else(|| {
                incoming
                    .current
                    .as_ref()
                    .map(|current| current.entries.as_slice())
            })
            .unwrap_or_default();
        let realm_stream = snapshot
            .and_then(|snapshot| Some(&snapshot.realm_id))
            .or_else(|| incoming.current.as_ref().map(|current| &current.realm_id))
            .map(|realm_id| arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            });
        for row in rows {
            let CurrentState::Value {
                selector,
                value,
                revision,
            } = row;
            let target_ref = match selector {
                CurrentSelector::ObjectRedaction { target_ref } => target_ref.as_str(),
                CurrentSelector::MessageRevision { message_id }
                    if matches!(value["state"].as_str(), Some("redacted" | "tombstoned")) =>
                {
                    message_id.as_str()
                }
                _ => continue,
            };
            let Some(source_stream_ref) = realm_stream.as_ref() else {
                continue;
            };
            if matches!(selector, CurrentSelector::ObjectRedaction { .. }) {
                let redaction: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(value.clone())?;
                redaction.validate_at_revision(target_ref, revision)?;
                redaction.validate_realm(source_stream_ref.require_realm_id()?)?;
            }
            let event = target_ref.parse::<arkret_sdk::EventId>().ok();
            let message = MessageId::new(target_ref).ok();
            if event.is_none() && message.is_none() {
                continue;
            }
            if let Some(event) = event {
                self.stage_search_disclosure(
                    &event,
                    SearchDisclosure::Redacted {
                        source_stream_ref: source_stream_ref.clone(),
                    },
                    committed,
                    suffix,
                    writes,
                )
                .await?;
                continue;
            }
            // Event spellings must never become terminal Message state.
            let Some(message) = message else {
                continue;
            };
            let prefix = format!("{}search/{message}/", self.prefix);
            let key = format!("{prefix}{suffix}");
            let mut record: SearchRecord = match writes.get(&key) {
                Some(bytes) => serde_json::from_slice(bytes)?,
                None => self.latest(&prefix, committed).await?.unwrap_or_default(),
            };
            anyhow::ensure!(
                record
                    .create
                    .as_ref()
                    .is_none_or(|create| &create.commit.stream_ref == source_stream_ref)
                    && record
                        .revision
                        .as_ref()
                        .is_none_or(|revision| &revision.commit.stream_ref == source_stream_ref)
                    && record
                        .redaction_stream
                        .as_ref()
                        .is_none_or(|stream| stream == source_stream_ref),
                "search current redaction crosses the target security scope"
            );
            record.redacted = true;
            record.redaction_stream = Some(source_stream_ref.clone());
            record.create = None;
            record.revision = None;
            writes.insert(key, serde_json::to_vec(&record)?);
            targets.insert(
                format!("{}search-target/{message}", self.prefix),
                serde_json::to_vec(&message)?,
            );
        }
        Ok(())
    }

    /// A physical page has at most 32 logical messages. No raw-operation or
    /// Realm-wide current scan is used, and one result retains at most two Events.
    pub(crate) async fn read_search_page(
        &self,
        actor: &arkret_sdk::ActorId,
        after: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> anyhow::Result<SearchPage> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let prefix = format!("{}search-target/", self.prefix);
        anyhow::ensure!(
            after.is_none_or(|key| key.starts_with(&prefix)),
            "search cursor belongs to another account"
        );
        let entries = self.backend.scan(&prefix, None, after, 32).await?;
        let mut next = if entries.len() == 32 {
            entries.last().map(|(key, _)| key.clone())
        } else {
            None
        };
        let mut rows = Vec::new();
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let mut rejected = [0u32; 25];
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let scanned_entries = entries.len();
        let mut recheck_at = None;
        let mut used = 0;
        let mut consumed = after.map(str::to_owned);
        for (key, bytes) in entries {
            let message: MessageId = serde_json::from_slice(&bytes)?;
            let Some(record) = self
                .latest::<SearchRecord>(&format!("{}search/{message}/", self.prefix), generation)
                .await?
            else {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                {
                    rejected[20] += 1;
                }
                consumed = Some(key);
                continue;
            };
            let size = serde_json::to_vec(&record)?.len();
            if used + size > 8 * 1024 * 1024 && !rows.is_empty() {
                next = consumed;
                break;
            }
            consumed = Some(key);
            if size > 8 * 1024 * 1024 {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                {
                    rejected[23] += 1;
                }
                continue;
            }
            used += size;
            let Some(carrier) = record.revision.as_ref().or(record.create.as_ref()) else {
                continue;
            };
            if record.redacted
                || !self
                    .search_revision_is_current(&message, carrier, generation, &record)
                    .await?
            {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                {
                    rejected[22] += 1;
                }
                continue;
            }
            if let (Some(create), Some(revision)) = (&record.create, &record.revision) {
                let context = revision
                    .event
                    .typed_payload::<arkret_sdk::event_spec::MessageRevise>()?
                    .creation_context;
                if revision.commit.stream_position <= create.commit.stream_position
                    || context.created_by != create.event.actor_id
                    || context.created_at != create.event.created_at
                    || context.strand_id
                        != create
                            .event
                            .typed_payload::<arkret_sdk::event_spec::MessageCreate>()?
                            .strand_id
                {
                    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                    {
                        rejected[24] += 1;
                    }
                    continue;
                }
            }
            // Evaluate the visible replacement independently. A retained but
            // undisclosable create cannot contribute its body or block a later edit.
            if !self
                .search_visible(
                    carrier,
                    actor,
                    generation,
                    now,
                    &mut recheck_at,
                    #[cfg(all(
                        target_arch = "wasm32",
                        feature = "wasm-localstorage-secrets-test"
                    ))]
                    &mut rejected,
                )
                .await?
            {
                continue;
            }
            if record.revision.is_some()
                && let Some(create) = record.create.as_ref()
                && self
                    .search_visible(
                        create,
                        actor,
                        generation,
                        now,
                        &mut recheck_at,
                        #[cfg(all(
                            target_arch = "wasm32",
                            feature = "wasm-localstorage-secrets-test"
                        ))]
                        &mut rejected,
                    )
                    .await?
            {
                rows.push(create.clone());
            }
            rows.push(carrier.clone());
        }
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(phase = "index_search_gates", scanned_entries, returned_rows = rows.len(), rejected = ?rejected,
            "local search lifecycle");
        let mut cuts = BTreeMap::new();
        let mut sensitive = BTreeMap::new();
        for full in &rows {
            let realm = &full.event.require_realm_id()?;
            if !cuts.contains_key(realm) {
                cuts.insert(
                    realm.clone(),
                    self.search_grant_cut(realm, generation).await?,
                );
            }
            let fields = cuts[realm].fields(actor, full, now, &mut recheck_at)?;
            if !fields.is_empty() {
                sensitive.insert(full.event.event_id.clone(), fields);
            }
        }
        Ok(SearchPage {
            sensitive,
            rows,
            next,
            generation,
            recheck_at,
        })
    }

    pub(crate) async fn search_grant_cut(
        &self,
        realm: &arkret_wire::RealmId,
        generation: u64,
    ) -> anyhow::Result<MemberReadGrantCut> {
        let progress = self.progress_at(realm.as_str(), generation).await?;
        let cut = progress
            .signed_snapshot
            .ok_or_else(|| anyhow::anyhow!("search requires a verified snapshot"))?;
        let ids = cut
            .search_grants
            .ok_or_else(|| anyhow::anyhow!("search requires a signed grant inventory"))?;
        let mut grants = BTreeMap::new();
        for id in ids {
            let Some(CurrentState::Value { value, .. }) = self
                .ready_selector(
                    realm.as_str(),
                    &CurrentSelector::CapabilityGrant {
                        grant_id: id.clone(),
                    },
                    generation,
                )
                .await?
            else {
                anyhow::bail!("search grant coverage is incomplete");
            };
            if arkret_models_kernel::governance::grant_constraint::has_retired_session_constraint(
                &value,
            ) {
                continue;
            }
            let grant: arkret_sdk::CapabilityGrant = serde_json::from_value(value)?;
            anyhow::ensure!(
                grant.id == id && grant.realm_id.as_ref() == Some(realm),
                "search grant differs from its selector"
            );
            grants.insert(id, grant);
        }
        let root = if grants.is_empty() {
            None
        } else {
            self.ready_selector(
                realm.as_str(),
                &CurrentSelector::RealmAuthorityRoot,
                generation,
            )
            .await?
            .map(|CurrentState::Value { value, .. }| serde_json::from_value(value))
            .transpose()?
        };
        Ok(MemberReadGrantCut { grants, root })
    }
}
