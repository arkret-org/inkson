use super::*;

impl CurrentIndex {
    /// Deduplicate live-update cleanup by selector and rotate its scan position.
    /// The queue carries no authority: only versions at the committed pointer
    /// may be reclaimed, including when an uncommitted stage created the task.
    pub(super) async fn prune_live_versions(&self, generation: u64) -> anyhow::Result<bool> {
        let prefix = format!("{}prune/", self.prefix);
        let cursor_key = format!("{}prune-position", self.prefix);
        let after: Option<String> = self
            .backend
            .get(&cursor_key)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?;
        let mut rows = self
            .backend
            .scan(&prefix, None, after.as_deref(), 1)
            .await?;
        if rows.is_empty() && after.is_some() {
            rows = self.backend.scan(&prefix, None, None, 1).await?;
        }
        let Some((task_key, bytes)) = rows.into_iter().next() else {
            return Ok(false);
        };
        let task: PruneTask = serde_json::from_slice(&bytes)?;
        let row_prefix = self.row_prefix(&task.realm, &task.selector)?;
        let versions = self
            .backend
            .keys(
                &row_prefix,
                Some(&format!("{row_prefix}{}", version(generation))),
                None,
                100,
            )
            .await?;
        let mut deletes: Vec<String> = versions.iter().skip(1).cloned().collect();
        if versions.len() < 100 {
            deletes.push(task_key.clone());
        }
        self.backend
            .apply(deletes, vec![(cursor_key, serde_json::to_vec(&task_key)?)])
            .await?;
        Ok(true)
    }

    /// One bounded page of per-logical-key version compaction.
    ///
    /// Versions above the committed pointer belong to an unfinished stage and
    /// are never touched. At or below it only the newest can still answer
    /// `latest` or `latest_generation`, so the rest are bytes. Nothing is
    /// rewritten: a retained key keeps the generation the reader compares
    /// against the refresh and reset floors.
    pub(super) async fn compact_versions(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        generation: u64,
    ) -> anyhow::Result<(Vec<String>, Option<String>)> {
        let keys = self.backend.keys(prefix, None, cursor, PAGE_LIMIT).await?;
        let Some(next) = keys.last().cloned() else {
            return Ok((Vec::new(), None));
        };
        let mut deletes = Vec::new();
        let mut logical = String::new();
        let mut retained = false;
        for (position, key) in keys.iter().enumerate() {
            let (key_logical, key_generation) = split_version(key)?;
            if key_logical != logical {
                logical = key_logical.to_owned();
                // A page can open inside a logical key whose survivor an
                // earlier pass already passed, so ask instead of assuming.
                retained = position == 0
                    && self
                        .backend
                        .keys(
                            key_logical,
                            Some(&format!("{key_logical}{}", version(generation))),
                            None,
                            1,
                        )
                        .await?
                        .first()
                        .is_some_and(|survivor| survivor.as_str() < key.as_str());
            }
            if key_generation > generation {
                continue;
            }
            if retained {
                deletes.push(key.clone());
            } else {
                retained = true;
            }
        }
        Ok((deletes, Some(next)))
    }

    /// Rotate the compaction quota across the metadata prefixes so a Realm that
    /// keeps rewriting one of them cannot starve the others.
    pub(super) async fn compact_metadata(&self, generation: u64) -> anyhow::Result<bool> {
        let cursor_key = format!("{}meta-position", self.prefix);
        let mut position: MetaPosition = self.load_state(&cursor_key).await?;
        position.stream %= META_STREAMS.len();
        let prefix = format!("{}{}", self.prefix, META_STREAMS[position.stream]);
        let (deletes, next) = self
            .compact_versions(&prefix, position.cursor.as_deref(), generation)
            .await?;
        match next {
            Some(next) => position.cursor = Some(next),
            None => {
                position.stream = (position.stream + 1) % META_STREAMS.len();
                position.cursor = None;
            }
        }
        let reclaimed = !deletes.is_empty();
        self.backend
            .apply(deletes, vec![(cursor_key, serde_json::to_vec(&position)?)])
            .await?;
        Ok(reclaimed)
    }

    /// One bounded page of roots. Every stored version is treated as a root,
    /// including the ones an unfinished stage wrote: over-retaining costs a
    /// cycle, while under-marking would delete evidence a reader still needs.
    /// Compaction removes the superseded versions, so the root set converges.
    pub(super) async fn mark_roots(
        &self,
        stream: usize,
        cursor: Option<&str>,
    ) -> anyhow::Result<(Vec<String>, Option<String>)> {
        let prefix = format!("{}{}", self.prefix, MARK_STREAMS[stream]);
        let rows = self.backend.scan(&prefix, None, cursor, PAGE_LIMIT).await?;
        let mut snapshots = Vec::new();
        let mut next = None;
        for (key, bytes) in rows {
            if MARK_STREAMS[stream] == "progress/" {
                let progress: CurrentRealmProgress = serde_json::from_slice(&bytes)?;
                if let Some(cut) = &progress.signed_snapshot {
                    snapshots.push(snapshot_key(cut.snapshot_id.as_str())?);
                }
                if let Some(baseline) = &progress.baseline {
                    snapshots.push(snapshot_key(baseline.snapshot_cursor.as_str())?);
                }
            } else {
                let mark: CoverageMark = serde_json::from_slice(&bytes)?;
                snapshots.push(snapshot_key(&mark.snapshot)?);
            }
            next = Some(key);
        }
        Ok((snapshots, next))
    }

    /// One bounded page of `seen` evidence. A snapshot no root reaches is gone
    /// from both readers, so its evidence at or below the committed pointer is
    /// deleted outright; a snapshot still rooted only loses superseded
    /// versions. Future generations stay untouched in either case.
    pub(super) async fn sweep_seen(
        &self,
        epoch: u64,
        cursor: Option<&str>,
        generation: u64,
    ) -> anyhow::Result<(Vec<String>, Option<String>)> {
        let prefix = format!("{}seen/", self.prefix);
        let keys = self.backend.keys(&prefix, None, cursor, PAGE_LIMIT).await?;
        let Some(next) = keys.last().cloned() else {
            return Ok((Vec::new(), None));
        };
        let mut marks = BTreeMap::<String, bool>::new();
        let mut deletes = Vec::new();
        let mut logical = String::new();
        let mut retained = false;
        for (position, key) in keys.iter().enumerate() {
            let (key_logical, key_generation) = split_version(key)?;
            if key_logical != logical {
                logical = key_logical.to_owned();
                retained = position == 0
                    && self
                        .backend
                        .keys(
                            key_logical,
                            Some(&format!("{key_logical}{}", version(generation))),
                            None,
                            1,
                        )
                        .await?
                        .first()
                        .is_some_and(|survivor| survivor.as_str() < key.as_str());
            }
            if key_generation > generation {
                continue;
            }
            let snapshot = key_logical
                .strip_prefix(&prefix)
                .and_then(|rest| rest.split('/').next())
                .ok_or_else(|| anyhow::anyhow!("current seen key carries no snapshot"))?
                .to_owned();
            let marked = match marks.get(&snapshot) {
                Some(marked) => *marked,
                None => {
                    let marked = self
                        .backend
                        .get(&self.gc_mark_key(epoch, &snapshot))
                        .await?
                        .is_some();
                    marks.insert(snapshot, marked);
                    marked
                }
            };
            if !marked || retained {
                deletes.push(key.clone());
            } else {
                retained = true;
            }
        }
        Ok((deletes, Some(next)))
    }

    /// One bounded step of the reachability cycle. The batch of deletes and the
    /// phase, epoch and cursor advance reach the backend in a single apply, so
    /// a crash keeps the whole step or none of it and a replay resumes at the
    /// same position rather than skipping the unfinished batch.
    pub(super) async fn collect_garbage(
        &self,
        generation: u64,
        wake: bool,
    ) -> anyhow::Result<bool> {
        let state_key = self.gc_state_key();
        let mut state: GcState = self.load_state(&state_key).await?;
        if state.idle && !wake {
            return Ok(false);
        }
        state.idle = false;
        state.dirty |= wake;
        let mut deletes = Vec::new();
        let mut writes = Vec::new();
        match state.phase {
            GcPhase::Purge => {
                let prefix = self.gc_mark_prefix();
                let current = format!("{prefix}{:020}/", state.epoch);
                for key in self.backend.keys(&prefix, None, None, PAGE_LIMIT).await? {
                    if key.as_str() < current.as_str() {
                        deletes.push(key);
                    }
                }
                if deletes.is_empty() {
                    state.phase = GcPhase::Mark;
                    state.stream = 0;
                    state.cursor = None;
                }
            }
            GcPhase::Mark => {
                state.stream %= MARK_STREAMS.len();
                let (snapshots, next) = self
                    .mark_roots(state.stream, state.cursor.as_deref())
                    .await?;
                for snapshot in snapshots {
                    writes.push((
                        self.gc_mark_key(state.epoch, &snapshot),
                        serde_json::to_vec(&true)?,
                    ));
                }
                match next {
                    Some(next) => state.cursor = Some(next),
                    None => {
                        state.cursor = None;
                        if state.stream + 1 < MARK_STREAMS.len() {
                            state.stream += 1;
                        } else {
                            state.phase = GcPhase::Sweep;
                        }
                    }
                }
            }
            GcPhase::Sweep => {
                let (batch, next) = self
                    .sweep_seen(state.epoch, state.cursor.as_deref(), generation)
                    .await?;
                state.reclaimed |= !batch.is_empty();
                deletes = batch;
                match next {
                    Some(next) => state.cursor = Some(next),
                    None => {
                        // A cycle that reclaimed nothing and saw no root change
                        // has no work left until a frame publishes another root
                        // or compaction retires one.
                        state.idle = !state.reclaimed && !state.dirty;
                        state.reclaimed = false;
                        state.dirty = false;
                        state.epoch += 1;
                        state.phase = GcPhase::Purge;
                        state.stream = 0;
                        state.cursor = None;
                    }
                }
            }
        }
        let reclaimed = !deletes.is_empty();
        writes.push((state_key, serde_json::to_vec(&state)?));
        self.backend.apply(deletes, writes).await?;
        Ok(reclaimed)
    }

    pub(crate) fn maintenance_generation(&self) -> Option<u64> {
        (!self.is_poisoned()).then(|| self.generation.load(Ordering::Acquire))
    }

    /// At most two selectors and 200 historical row keys per pass. Logical
    /// coverage removal was already atomic with the frame; this reclaims bytes.
    pub(crate) async fn maintain(&self) -> anyhow::Result<bool> {
        let index = self.clone();
        complete_independently(async move { index.maintain_locked().await }).await
    }

    pub(super) async fn maintain_locked(&self) -> anyhow::Result<bool> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let mut maintained = self.prune_live_versions(generation).await?;
        // Each reclaimer takes its own fixed share of the pass before the queue
        // that produces the most work runs, so none of them can be starved by a
        // Realm that keeps writing. Retiring a metadata version can orphan a
        // snapshot, so it wakes an idle reachability cycle.
        let retired_metadata = self.compact_metadata(generation).await?;
        maintained |= retired_metadata;
        maintained |= self.collect_garbage(generation, retired_metadata).await?;
        let manifests = format!("{}stage/", self.prefix);
        let older = self
            .backend
            .keys(
                &manifests,
                None,
                Some(&format!("{manifests}{}", version(generation))),
                100,
            )
            .await?;
        if !older.is_empty() {
            self.backend.apply(older, Vec::new()).await?;
            maintained = true;
        }
        let tasks = format!("{}cleanup/", self.prefix);
        let cursor_key = format!("{}cleanup-position", self.prefix);
        let after: Option<String> = self
            .backend
            .get(&cursor_key)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?;
        let lower = format!("{tasks}{}", version(generation));
        let mut rows = self
            .backend
            .scan(&tasks, Some(&lower), after.as_deref(), 1)
            .await?;
        if rows.is_empty() && after.is_some() {
            rows = self.backend.scan(&tasks, Some(&lower), None, 1).await?;
        }
        let Some((task_key, bytes)) = rows.into_iter().next() else {
            return Ok(maintained);
        };
        let mut task: CleanupTask = serde_json::from_slice(&bytes)?;
        let prefix = format!("{}target/{}/", self.prefix, hash(&task.realm)?);
        let Some((index_key, bytes)) = self
            .backend
            .scan(&prefix, None, task.after.as_deref(), 1)
            .await?
            .into_iter()
            .next()
        else {
            self.backend
                .apply(
                    vec![task_key.clone()],
                    vec![(cursor_key, serde_json::to_vec(&task_key)?)],
                )
                .await?;
            return Ok(true);
        };
        let selector: CurrentSelector = serde_json::from_slice(&bytes)?;
        let row_prefix = self.row_prefix(&task.realm, &selector)?;
        let versions = self
            .backend
            .keys(
                &row_prefix,
                Some(&format!("{row_prefix}{}", version(generation))),
                None,
                100,
            )
            .await?;
        let visible = self
            .visible_selector(&task.realm, &selector, generation)
            .await?;
        let mut deletes = Vec::new();
        let mut writes = Vec::new();
        if visible.is_none() {
            if let Some(key) = versions.first() {
                let bytes = self
                    .backend
                    .get(key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("current version disappeared"))?;
                let entry: CurrentState = serde_json::from_slice(&bytes)?;
                let row_generation = self.latest_generation(&row_prefix, generation).await?;
                if self
                    .retired(&task.realm, &selector, generation)
                    .await?
                    .is_none_or(|retired| retired.generation < row_generation)
                {
                    writes.push((
                        format!(
                            "{}{}",
                            self.retired_prefix(&task.realm, &selector)?,
                            version(generation)
                        ),
                        serde_json::to_vec(&RetiredEntry {
                            revision: revision_of(&entry).clone(),
                            target: target_of(&selector),
                            digest: hash(&entry)?,
                            generation,
                        })?,
                    ));
                }
            }
            deletes.extend(versions.iter().cloned());
            if versions.len() < 100 {
                // This scan reaches and deletes each concrete index key.
                deletes.push(index_key.clone());
                task.after = Some(index_key);
            }
        } else {
            // Retain the latest live row and prune older versions in bounded chunks.
            deletes.extend(versions.iter().skip(1).cloned());
            if versions.len() < 100 {
                task.after = Some(index_key);
            }
        }
        writes.push((cursor_key, serde_json::to_vec(&task_key)?));
        writes.push((task_key, serde_json::to_vec(&task)?));
        self.backend.apply(deletes, writes).await?;
        Ok(true)
    }
}
